package api

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/passtuck/backend-go/internal/httpx"
	"github.com/passtuck/backend-go/internal/plans"
)

func (s *Server) adminRoutes(r *httpx.Router) {
	r.Handle("GET /api/admin/stats", s.admin(s.adminStats), httpx.Limit(60))
	r.Handle("GET /api/admin/orgs", s.admin(s.adminOrgs), httpx.Limit(60))
	r.Handle("GET /api/admin/orgs/{orgId}", s.admin(s.adminOrg), httpx.Limit(60))
	r.Handle("PUT /api/admin/orgs/{orgId}/plan", s.admin(s.adminSetPlan), httpx.Limit(30))
	r.Handle("GET /api/admin/users", s.admin(s.adminUsers), httpx.Limit(60))
	r.Handle("GET /api/admin/plans", s.admin(s.adminPlans), httpx.Limit(60))
	r.Handle("PUT /api/admin/plans", s.admin(s.adminSavePlans), httpx.Limit(30))
	r.Handle("GET /api/plans", s.publicPlans, httpx.Public(), httpx.Limit(120))
}

func (s *Server) publicPlans(w http.ResponseWriter, r *http.Request) error {
	w.Header().Set("Cache-Control", "public, max-age=60")
	return reply(w, 200, plans.Current().Active(time.Now()))
}

func (s *Server) adminPlans(w http.ResponseWriter, r *http.Request) error {
	return reply(w, 200, plans.Current())
}

func (s *Server) adminSavePlans(w http.ResponseWriter, r *http.Request) error {
	var c plans.Catalog
	if err := decode(r, &c); err != nil {
		return err
	}
	if err := plans.Save(r.Context(), s.DB, c); errors.Is(err, plans.ErrInvalid) {
		return httpx.ErrInvalidRequest
	} else if err != nil {
		return err
	}
	if s.paddleOn() {
		if _, err := s.paddleCatalog(r.Context(), true); err != nil {
			s.Log.Error("paddle sync after saving plans", "error", err)
		}
	}
	return reply(w, 200, plans.Current())
}

func (s *Server) admin(h func(http.ResponseWriter, *http.Request) error) func(http.ResponseWriter, *http.Request) error {
	return func(w http.ResponseWriter, r *http.Request) error {
		a, err := s.rootAccess(r)
		if err != nil {
			return err
		}
		if !a.admin {
			return httpx.Fail(403, "forbidden")
		}
		return h(w, r)
	}
}

type rootAccess struct {
	email        string
	admin, owner bool
}

func (s *Server) rootAccess(r *http.Request) (rootAccess, error) {
	var a rootAccess
	var kind string
	err := s.DB.QueryRow(r.Context(), `
		SELECT u.email, EXISTS (SELECT 1 FROM root_admins a WHERE a.email = u.email), COALESCE((SELECT kind FROM sessions WHERE id::text = $2), '')
		FROM users u WHERE u.id = $1`, me(r), httpx.SessionID(r)).Scan(&a.email, &a.admin, &kind)
	if err == pgx.ErrNoRows {
		return a, httpx.ErrUnauthorized
	}
	if kind == "extension" {
		return rootAccess{email: a.email}, err
	}
	a.owner = slices.Contains(s.Config.RootOwners, a.email)
	a.admin = a.admin || a.owner
	return a, err
}

func (s *Server) rootRoutes(r *httpx.Router) {
	r.Handle("GET /api/admin/access", s.admin(s.rootAccessInfo), httpx.Limit(60))
	r.Handle("POST /api/admin/access", s.admin(s.rootGrant), httpx.Limit(30))
	r.Handle("DELETE /api/admin/access", s.admin(s.rootRevoke), httpx.Limit(30))
}

func (s *Server) rootAccessInfo(w http.ResponseWriter, r *http.Request) error {
	a, err := s.rootAccess(r)
	if err != nil {
		return err
	}
	out := map[string]any{"email": a.email, "owner": a.owner}
	if !a.owner {
		return reply(w, 200, out)
	}
	rows, err := s.DB.Query(r.Context(), `
		SELECT a.email, a.added_at, EXISTS (SELECT 1 FROM users u WHERE u.email = a.email) FROM root_admins a ORDER BY a.added_at`)
	if err != nil {
		return err
	}
	admins, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (map[string]any, error) {
		var email string
		var at time.Time
		var registered bool
		err := row.Scan(&email, &at, &registered)
		return map[string]any{"email": email, "addedAt": httpx.TimeOf(at), "registered": registered}, err
	})
	if err != nil {
		return err
	}
	out["owners"] = s.Config.RootOwners
	out["admins"] = list(admins)
	return reply(w, 200, out)
}

func (s *Server) rootOwnerEmail(r *http.Request, email string) (string, string, error) {
	a, err := s.rootAccess(r)
	if err != nil {
		return "", "", err
	}
	if !a.owner {
		return "", "", httpx.Fail(403, "forbidden")
	}
	e, valid := httpx.NormalizeEmail(email)
	if !valid {
		return "", "", httpx.ErrInvalidRequest
	}
	return a.email, e, nil
}

func (s *Server) rootGrant(w http.ResponseWriter, r *http.Request) error {
	var b struct {
		Email string `json:"email"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	by, email, err := s.rootOwnerEmail(r, b.Email)
	if err != nil {
		return err
	}
	tag, err := s.DB.Exec(r.Context(), `INSERT INTO root_admins (email, added_by) SELECT email, $2 FROM users WHERE email = $1 ON CONFLICT (email) DO NOTHING`, email, by)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		var exists bool
		if err := s.DB.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM users WHERE email = $1)`, email).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return httpx.Fail(404, "user_not_found")
		}
	}
	return ok(w)
}

func (s *Server) rootRevoke(w http.ResponseWriter, r *http.Request) error {
	_, email, err := s.rootOwnerEmail(r, r.URL.Query().Get("email"))
	if err != nil {
		return err
	}
	if _, err := s.DB.Exec(r.Context(), `DELETE FROM root_admins WHERE email = $1`, email); err != nil {
		return err
	}
	return ok(w)
}

func (s *Server) adminStats(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var users, orgs, members, projects, items, requests, activeUsers int
	err := s.DB.QueryRow(ctx, `
		SELECT (SELECT count(*)::int FROM users),
		       (SELECT count(*)::int FROM orgs),
		       (SELECT count(*)::int FROM org_members WHERE status IN ('active', 'pending')),
		       (SELECT count(*)::int FROM projects WHERE deleted_at IS NULL),
		       (SELECT count(*)::int FROM items WHERE deleted_at IS NULL),
		       (SELECT count(*)::int FROM requests),
		       (SELECT count(DISTINCT user_id)::int FROM sessions WHERE last_seen_at > now() - interval '30 days')`).
		Scan(&users, &orgs, &members, &projects, &items, &requests, &activeUsers)
	if err != nil {
		return err
	}
	rows, err := s.DB.Query(ctx, `
		SELECT CASE WHEN plan = 'free' OR (plan_until IS NOT NULL AND plan_until <= now()) THEN 'free' ELSE plan END, count(*)::int
		FROM orgs GROUP BY 1`)
	if err != nil {
		return err
	}
	byPlan := map[string]int{plans.Free: 0, plans.Pro: 0, plans.Agency: 0}
	for rows.Next() {
		var p string
		var n int
		if err := rows.Scan(&p, &n); err != nil {
			rows.Close()
			return err
		}
		byPlan[p] = n
	}
	rows.Close()
	daily := func(table string) ([]map[string]any, error) {
		rows, err := s.DB.Query(ctx, `
			SELECT d::date, (SELECT count(*)::int FROM `+table+` t WHERE t.created_at >= d AND t.created_at < d + interval '1 day')
			FROM generate_series(date_trunc('day', now()) - interval '29 days', date_trunc('day', now()), interval '1 day') d ORDER BY d`)
		if err != nil {
			return nil, err
		}
		return pgx.CollectRows(rows, func(row pgx.CollectableRow) (map[string]any, error) {
			var day time.Time
			var n int
			err := row.Scan(&day, &n)
			return map[string]any{"day": day.Format("2006-01-02"), "count": n}, err
		})
	}
	signups, err := daily("users")
	if err != nil {
		return err
	}
	newOrgs, err := daily("orgs")
	if err != nil {
		return err
	}
	rows, err = s.DB.Query(ctx, `
		SELECT page, sum(count)::int FROM signup_pages WHERE day > current_date - 30
		GROUP BY page ORDER BY 2 DESC, page LIMIT 100`)
	if err != nil {
		return err
	}
	pages, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (map[string]any, error) {
		var page string
		var n int
		err := row.Scan(&page, &n)
		return map[string]any{"page": page, "count": n}, err
	})
	if err != nil {
		return err
	}
	return reply(w, 200, map[string]any{
		"users": users, "activeUsers30d": activeUsers, "orgs": orgs, "members": members, "projects": projects,
		"items": items, "requests": requests, "byPlan": byPlan, "signupPages": list(pages), "signups": signups, "newOrgs": newOrgs,
		"prices": map[string]int{plans.Pro: plans.Current().Pro.Month, plans.Agency: plans.Current().Agency.Month, "seat": plans.Current().Pro.SeatPrice},
	})
}

const adminOrgSelect = `
	SELECT o.id, o.name, o.created_at, o.plan, o.plan_until, o.plan_extra_seats, o.plan_note,
	       (SELECT u.email FROM org_members m JOIN users u ON u.id = m.user_id
	        WHERE m.org_id = o.id AND m.role = 'owner' AND m.status = 'active' ORDER BY m.joined_at LIMIT 1),
	       (SELECT count(*)::int FROM org_members m WHERE m.org_id = o.id AND m.status IN ('active', 'pending')),
	       (SELECT count(*)::int FROM projects p WHERE p.org_id = o.id AND p.deleted_at IS NULL),
	       (SELECT count(*)::int FROM items i JOIN projects p ON p.id = i.project_id WHERE p.org_id = o.id AND i.deleted_at IS NULL),
	       (SELECT count(*)::int FROM items i JOIN projects p ON p.id = i.project_id WHERE p.org_id = o.id AND i.has_totp AND i.deleted_at IS NULL AND p.deleted_at IS NULL),
	       (SELECT max(l.at) FROM access_log l WHERE l.org_id = o.id)
	FROM orgs o`

func scanAdminOrg(row pgx.CollectableRow) (map[string]any, error) {
	var (
		id, name, plan, note            string
		createdAt                       time.Time
		until, lastActivity             *time.Time
		extra, members, projects, items int
		totp                            int
		owner                           *string
	)
	if err := row.Scan(&id, &name, &createdAt, &plan, &until, &extra, &note, &owner, &members, &projects, &items, &totp, &lastActivity); err != nil {
		return nil, err
	}
	effective := plans.Effective(plan, until, time.Now())
	return map[string]any{
		"id": id, "name": name, "createdAt": httpx.TimeOf(createdAt), "owner": owner,
		"plan": effective, "storedPlan": plan, "until": until, "extraSeats": extra, "note": note,
		"limits": plans.For(effective, extra), "members": members, "projects": projects, "items": items, "totpItems": totp,
		"lastActivity": lastActivity,
	}, nil
}

func (s *Server) adminOrgs(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	search := strings.TrimSpace(q.Get("q"))
	plan := q.Get("plan")
	if plan != "" && !plans.Valid(plan) {
		return httpx.ErrInvalidRequest
	}
	limit, offset := 50, 0
	if v, err := strconv.Atoi(q.Get("limit")); err == nil && v > 0 && v <= 200 {
		limit = v
	}
	if v, err := strconv.Atoi(q.Get("offset")); err == nil && v >= 0 {
		offset = v
	}
	rows, err := s.DB.Query(r.Context(), adminOrgSelect+`
		WHERE ($1 = '' OR o.name ILIKE '%' || $1 || '%' OR o.id::text = $1 OR EXISTS (
		        SELECT 1 FROM org_members m JOIN users u ON u.id = m.user_id WHERE m.org_id = o.id AND u.email ILIKE '%' || $1 || '%'))
		  AND ($2 = '' OR (CASE WHEN o.plan = 'free' OR (o.plan_until IS NOT NULL AND o.plan_until <= now()) THEN 'free' ELSE o.plan END) = $2)
		ORDER BY o.created_at DESC LIMIT $3 OFFSET $4`, search, plan, limit, offset)
	if err != nil {
		return err
	}
	out, err := pgx.CollectRows(rows, scanAdminOrg)
	if err != nil {
		return err
	}
	return reply(w, 200, list(out))
}

func (s *Server) adminOrg(w http.ResponseWriter, r *http.Request) error {
	orgID, err := pathID(r, "orgId")
	if err != nil {
		return err
	}
	ctx := r.Context()
	rows, err := s.DB.Query(ctx, adminOrgSelect+` WHERE o.id = $1`, orgID)
	if err != nil {
		return err
	}
	org, err := pgx.CollectExactlyOneRow(rows, scanAdminOrg)
	if err == pgx.ErrNoRows {
		return httpx.Fail(404, "not_found")
	}
	if err != nil {
		return err
	}
	rows, err = s.DB.Query(ctx, `
		SELECT u.email, m.role, m.status, m.joined_at FROM org_members m JOIN users u ON u.id = m.user_id
		WHERE m.org_id = $1 AND m.status <> 'removed' ORDER BY m.joined_at`, orgID)
	if err != nil {
		return err
	}
	members, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (map[string]any, error) {
		var email, role, status string
		var joined time.Time
		err := row.Scan(&email, &role, &status, &joined)
		return map[string]any{"email": email, "role": role, "status": status, "joinedAt": httpx.TimeOf(joined)}, err
	})
	if err != nil {
		return err
	}
	rows, err = s.DB.Query(ctx, `SELECT plan, plan_until, extra_seats, note, at FROM plan_changes WHERE org_id = $1 ORDER BY at DESC LIMIT 50`, orgID)
	if err != nil {
		return err
	}
	history, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (map[string]any, error) {
		var plan, note string
		var until *time.Time
		var extra int
		var at time.Time
		err := row.Scan(&plan, &until, &extra, &note, &at)
		return map[string]any{"plan": plan, "until": until, "extraSeats": extra, "note": note, "at": httpx.TimeOf(at)}, err
	})
	if err != nil {
		return err
	}
	org["memberList"] = list(members)
	org["history"] = list(history)
	return reply(w, 200, org)
}

func (s *Server) adminSetPlan(w http.ResponseWriter, r *http.Request) error {
	orgID, err := pathID(r, "orgId")
	if err != nil {
		return err
	}
	var b struct {
		Plan       string  `json:"plan"`
		Until      *string `json:"until"`
		ExtraSeats int     `json:"extraSeats"`
		Note       string  `json:"note"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	var until *time.Time
	if b.Until != nil && *b.Until != "" {
		t, ok := parseDate(*b.Until)
		if !ok || t == nil {
			return httpx.ErrInvalidRequest
		}
		until = t
	}
	note := strings.TrimSpace(b.Note)
	if err := httpx.Require(plans.Valid(b.Plan) && b.ExtraSeats >= 0 && b.ExtraSeats <= 10000 && len([]rune(note)) <= 500); err != nil {
		return err
	}
	if b.Plan == plans.Free {
		until, b.ExtraSeats = nil, 0
	}
	ctx := r.Context()
	err = s.DB.Tx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE orgs SET plan = $2, plan_until = $3, plan_extra_seats = $4, plan_note = $5 WHERE id = $1`,
			orgID, b.Plan, until, b.ExtraSeats, note)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return httpx.Fail(404, "not_found")
		}
		_, err = tx.Exec(ctx, `INSERT INTO plan_changes (org_id, plan, plan_until, extra_seats, note) VALUES ($1, $2, $3, $4, $5)`,
			orgID, b.Plan, until, b.ExtraSeats, note)
		return err
	})
	if err != nil {
		return err
	}
	s.Hub.Org(orgID)
	return ok(w)
}

func (s *Server) adminUsers(w http.ResponseWriter, r *http.Request) error {
	search := strings.TrimSpace(r.URL.Query().Get("q"))
	rows, err := s.DB.Query(r.Context(), `
		SELECT u.id, u.email, u.created_at, u.totp_secret IS NOT NULL,
		       (SELECT count(*)::int FROM org_members m WHERE m.user_id = u.id AND m.status <> 'removed'),
		       (SELECT max(se.last_seen_at) FROM sessions se WHERE se.user_id = u.id), u.banned_at IS NOT NULL
		FROM users u WHERE ($1 = '' OR u.email ILIKE '%' || $1 || '%')
		ORDER BY u.created_at DESC LIMIT 100`, search)
	if err != nil {
		return err
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (map[string]any, error) {
		var id, email string
		var created time.Time
		var tfa bool
		var teams int
		var lastSeen *time.Time
		var banned bool
		err := row.Scan(&id, &email, &created, &tfa, &teams, &lastSeen, &banned)
		return map[string]any{"id": id, "email": email, "createdAt": httpx.TimeOf(created), "twofa": tfa, "teams": teams, "lastSeen": lastSeen, "banned": banned}, err
	})
	if err != nil {
		return err
	}
	return reply(w, 200, list(out))
}
