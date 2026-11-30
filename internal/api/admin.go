package api

import (
	"crypto/subtle"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/passtuck/backend-go/internal/httpx"
	"github.com/passtuck/backend-go/internal/plans"
)

func (s *Server) adminRoutes(r *httpx.Router) {
	r.Handle("GET /api/admin/stats", s.admin(s.adminStats), httpx.Public(), httpx.Limit(60))
	r.Handle("GET /api/admin/orgs", s.admin(s.adminOrgs), httpx.Public(), httpx.Limit(60))
	r.Handle("GET /api/admin/orgs/{orgId}", s.admin(s.adminOrg), httpx.Public(), httpx.Limit(60))
	r.Handle("PUT /api/admin/orgs/{orgId}/plan", s.admin(s.adminSetPlan), httpx.Public(), httpx.Limit(30))
	r.Handle("GET /api/admin/users", s.admin(s.adminUsers), httpx.Public(), httpx.Limit(60))
}

func (s *Server) admin(h func(http.ResponseWriter, *http.Request) error) func(http.ResponseWriter, *http.Request) error {
	return func(w http.ResponseWriter, r *http.Request) error {
		want := s.Config.AdminToken
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if want == "" {
			return httpx.Fail(404, "not_found")
		}
		if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
			return httpx.Fail(401, "unauthorized")
		}
		return h(w, r)
	}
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
	return reply(w, 200, map[string]any{
		"users": users, "activeUsers30d": activeUsers, "orgs": orgs, "members": members, "projects": projects,
		"items": items, "requests": requests, "byPlan": byPlan, "signups": signups, "newOrgs": newOrgs,
		"prices": map[string]int{plans.Pro: 490, plans.Agency: 1290},
	})
}

const adminOrgSelect = `
	SELECT o.id, o.name, o.created_at, o.plan, o.plan_until, o.plan_extra_seats, o.plan_note,
	       (SELECT u.email FROM org_members m JOIN users u ON u.id = m.user_id
	        WHERE m.org_id = o.id AND m.role = 'owner' AND m.status = 'active' ORDER BY m.joined_at LIMIT 1),
	       (SELECT count(*)::int FROM org_members m WHERE m.org_id = o.id AND m.status IN ('active', 'pending')),
	       (SELECT count(*)::int FROM projects p WHERE p.org_id = o.id AND p.deleted_at IS NULL),
	       (SELECT count(*)::int FROM items i JOIN projects p ON p.id = i.project_id WHERE p.org_id = o.id AND i.deleted_at IS NULL),
	       (SELECT max(l.at) FROM access_log l WHERE l.org_id = o.id)
	FROM orgs o`

func scanAdminOrg(row pgx.CollectableRow) (map[string]any, error) {
	var (
		id, name, plan, note            string
		createdAt                       time.Time
		until, lastActivity             *time.Time
		extra, members, projects, items int
		owner                           *string
	)
	if err := row.Scan(&id, &name, &createdAt, &plan, &until, &extra, &note, &owner, &members, &projects, &items, &lastActivity); err != nil {
		return nil, err
	}
	effective := plans.Effective(plan, until, time.Now())
	return map[string]any{
		"id": id, "name": name, "createdAt": httpx.TimeOf(createdAt), "owner": owner,
		"plan": effective, "storedPlan": plan, "until": until, "extraSeats": extra, "note": note,
		"limits": plans.For(effective, extra), "members": members, "projects": projects, "items": items,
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
		       (SELECT max(se.last_seen_at) FROM sessions se WHERE se.user_id = u.id)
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
		err := row.Scan(&id, &email, &created, &tfa, &teams, &lastSeen)
		return map[string]any{"id": id, "email": email, "createdAt": httpx.TimeOf(created), "twofa": tfa, "teams": teams, "lastSeen": lastSeen}, err
	})
	if err != nil {
		return err
	}
	return reply(w, 200, list(out))
}
