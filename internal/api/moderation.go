package api

import (
	"context"
	"net/http"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/passtuck/backend-go/internal/httpx"
	"github.com/passtuck/backend-go/internal/sessions"
)

func (s *Server) moderationRoutes(r *httpx.Router) {
	r.Handle("POST /api/admin/users/{userId}/ban", s.admin(s.adminBan), httpx.Limit(20))
	r.Handle("DELETE /api/admin/users/{userId}/ban", s.admin(s.adminUnban), httpx.Limit(20))
	r.Handle("DELETE /api/admin/users/{userId}", s.admin(s.adminDeleteUser), httpx.Limit(10))
	r.Handle("DELETE /api/admin/orgs/{orgId}", s.admin(s.adminDeleteOrg), httpx.Limit(10))
}

type moderationBody struct {
	Confirm string `json:"confirm"`
	Reason  string `json:"reason"`
}

func (b moderationBody) reason() (string, error) {
	reason := strings.TrimSpace(b.Reason)
	return reason, httpx.Require(len([]rune(reason)) >= 3 && len([]rune(reason)) <= 500)
}

func (s *Server) moderationTarget(r *http.Request) (id, email, admin string, err error) {
	id, admin, err = s.supportTarget(r)
	if err != nil {
		return
	}
	if err = s.DB.QueryRow(r.Context(), `SELECT email FROM users WHERE id = $1`, id).Scan(&email); err != nil {
		return
	}
	var isAdmin bool
	if err = s.DB.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM root_admins WHERE email = $1)`, email).Scan(&isAdmin); err != nil {
		return
	}
	if email == admin || isAdmin || slices.Contains(s.Config.RootOwners, email) {
		err = httpx.Fail(409, "protected_account")
	}
	return
}

func (s *Server) adminBan(w http.ResponseWriter, r *http.Request) error {
	id, email, admin, err := s.moderationTarget(r)
	if err != nil {
		return err
	}
	var b moderationBody
	if err := decode(r, &b); err != nil {
		return err
	}
	reason, err := b.reason()
	if err != nil {
		return err
	}
	ctx := r.Context()
	var n int
	err = s.DB.Tx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE users SET banned_at = now(), banned_reason = $2 WHERE id = $1`, id, reason); err != nil {
			return err
		}
		n, err = s.Sessions.Revoke(ctx, tx, id, sessions.RevokeOpts{Devices: true})
		return err
	})
	if err != nil {
		return err
	}
	s.recordEvent(context.WithoutCancel(ctx), r, id, email, "", "support.ban", "ok", map[string]any{"by": admin, "reason": reason, "sessions": n})
	return ok(w)
}

func (s *Server) adminUnban(w http.ResponseWriter, r *http.Request) error {
	id, email, admin, err := s.moderationTarget(r)
	if err != nil {
		return err
	}
	if _, err := s.DB.Exec(r.Context(), `UPDATE users SET banned_at = NULL, banned_reason = '' WHERE id = $1`, id); err != nil {
		return err
	}
	s.recordEvent(context.WithoutCancel(r.Context()), r, id, email, "", "support.unban", "ok", map[string]any{"by": admin})
	return ok(w)
}

func (s *Server) adminDeleteUser(w http.ResponseWriter, r *http.Request) error {
	id, email, admin, err := s.moderationTarget(r)
	if err != nil {
		return err
	}
	var b moderationBody
	if err := decode(r, &b); err != nil {
		return err
	}
	reason, err := b.reason()
	if err != nil {
		return err
	}
	if err := httpx.Require(strings.EqualFold(strings.TrimSpace(b.Confirm), email)); err != nil {
		return err
	}
	ctx := r.Context()
	var peers []string
	err = s.DB.Tx(ctx, func(tx pgx.Tx) error {
		var blocked bool
		if err := tx.QueryRow(ctx, `
			SELECT EXISTS (
			  SELECT 1 FROM org_members m WHERE m.user_id = $1 AND m.role = 'owner' AND m.status = 'active'
			    AND NOT EXISTS (SELECT 1 FROM org_members o WHERE o.org_id = m.org_id AND o.user_id <> $1 AND o.role = 'owner' AND o.status = 'active')
			    AND EXISTS (SELECT 1 FROM org_members o WHERE o.org_id = m.org_id AND o.user_id <> $1 AND o.status IN ('active', 'pending')))`, id).Scan(&blocked); err != nil {
			return err
		}
		if blocked {
			return httpx.Fail(409, "sole_owner")
		}
		rows, err := tx.Query(ctx, `
			SELECT DISTINCT o.user_id::text FROM org_members m JOIN org_members o ON o.org_id = m.org_id
			WHERE m.user_id = $1 AND o.user_id <> $1 AND o.status IN ('active', 'pending')`, id)
		if err != nil {
			return err
		}
		if peers, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return err
		}
		if _, err := s.Sessions.Revoke(ctx, tx, id, sessions.RevokeOpts{}); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			DELETE FROM orgs WHERE id IN (SELECT org_id FROM org_members WHERE user_id = $1)
			  AND NOT EXISTS (SELECT 1 FROM org_members o WHERE o.org_id = orgs.id AND o.user_id <> $1 AND o.status IN ('active', 'pending'))`, id); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM users WHERE id = $1`, id)
		return err
	})
	if err != nil {
		return err
	}
	s.recordEvent(context.WithoutCancel(ctx), r, "", email, "", "support.delete_user", "ok", map[string]any{"by": admin, "reason": reason, "userId": id})
	if len(peers) > 0 {
		s.Hub.Orgs(peers...)
	}
	return ok(w)
}

func (s *Server) adminDeleteOrg(w http.ResponseWriter, r *http.Request) error {
	orgID, err := pathID(r, "orgId")
	if err != nil {
		return err
	}
	a, err := s.rootAccess(r)
	if err != nil {
		return err
	}
	var b moderationBody
	if err := decode(r, &b); err != nil {
		return err
	}
	reason, err := b.reason()
	if err != nil {
		return err
	}
	ctx := r.Context()
	var name string
	var members []string
	err = s.DB.Tx(ctx, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT name FROM orgs WHERE id = $1 FOR UPDATE`, orgID).Scan(&name); err == pgx.ErrNoRows {
			return httpx.ErrNotFound
		} else if err != nil {
			return err
		}
		if err := httpx.Require(strings.TrimSpace(b.Confirm) == strings.TrimSpace(name)); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT user_id::text FROM org_members WHERE org_id = $1 AND status IN ('active', 'pending')`, orgID)
		if err != nil {
			return err
		}
		if members, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM orgs WHERE id = $1`, orgID)
		return err
	})
	if err != nil {
		return err
	}
	s.recordEvent(context.WithoutCancel(ctx), r, me(r), a.email, "", "support.delete_org", "ok", map[string]any{"org": name, "orgId": orgID, "reason": reason, "members": len(members)})
	if len(members) > 0 {
		s.Hub.Orgs(members...)
	}
	return ok(w)
}
