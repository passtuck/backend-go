package api

import (
	"context"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/passtuck/backend-go/internal/httpx"
	"github.com/passtuck/backend-go/internal/sessions"
)

func (s *Server) supportRoutes(r *httpx.Router) {
	r.Handle("GET /api/admin/users/{userId}/support", s.admin(s.adminUserSupport), httpx.Limit(60))
	r.Handle("GET /api/admin/events", s.admin(s.adminEvents), httpx.Limit(60))
	r.Handle("POST /api/admin/users/{userId}/sign-out", s.admin(s.adminSignOut), httpx.Limit(20))
	r.Handle("POST /api/admin/users/{userId}/reset-unlock", s.admin(s.adminResetUnlock), httpx.Limit(20))
	r.Handle("POST /api/admin/users/{userId}/disable-2fa", s.admin(s.adminDisable2fa), httpx.Limit(10))
	r.Handle("GET /api/admin/orgs/{orgId}/support", s.admin(s.adminOrgSupport), httpx.Limit(60))
	s.moderationRoutes(r)
}

type querier interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

func maps(ctx context.Context, q querier, sql string, args ...any) ([]map[string]any, error) {
	rows, err := q.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, pgx.RowToMap)
	if out == nil {
		out = []map[string]any{}
	}
	return out, err
}

func (s *Server) adminUserSupport(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "userId")
	if err != nil {
		return err
	}
	ctx := r.Context()
	users, err := maps(ctx, s.DB, `
		SELECT u.id::text AS "id", u.email AS "email", u.created_at AS "createdAt", u.locale AS "locale",
		       u.totp_secret IS NOT NULL AS "twofa", u.totp_policy AS "totpPolicy",
		       (SELECT count(*)::int FROM totp_backup_codes c WHERE c.user_id = u.id AND c.used_at IS NULL) AS "backupLeft",
		       (SELECT count(*)::int FROM totp_backup_codes c WHERE c.user_id = u.id) AS "backupTotal",
		       u.recovery_created_at AS "recoveryAt", u.avatar_updated_at IS NOT NULL AS "avatar",
		       (SELECT max(last_seen_at) FROM sessions se WHERE se.user_id = u.id) AS "lastSeen",
		       (SELECT count(*)::int FROM sessions se WHERE se.user_id = u.id AND se.revoked_at IS NULL AND se.expires_at > now()) AS "activeSessions",
		       u.banned_at AS "bannedAt", u.banned_reason AS "bannedReason"
		FROM users u WHERE u.id = $1`, id)
	if err != nil {
		return err
	}
	if len(users) == 0 {
		return httpx.ErrNotFound
	}
	out := users[0]
	email, _ := out["email"].(string)
	parts := []struct {
		key, sql string
		args     []any
	}{
		{"teams", `
			SELECT o.id::text AS "id", o.name AS "name", m.role AS "role", m.status AS "status", m.joined_at AS "joinedAt", m.removed_at AS "removedAt",
			       o.plan AS "plan", o.require_2fa AS "require2fa",
			       (SELECT u2.email FROM org_members m2 JOIN users u2 ON u2.id = m2.user_id WHERE m2.org_id = o.id AND m2.role = 'owner' AND m2.status = 'active' ORDER BY m2.joined_at LIMIT 1) AS "owner",
			       (SELECT count(*)::int FROM org_members m3 WHERE m3.org_id = o.id AND m3.status = 'active') AS "members"
			FROM org_members m JOIN orgs o ON o.id = m.org_id WHERE m.user_id = $1 ORDER BY m.status, m.joined_at`, []any{id}},
		{"sessions", `
			SELECT id::text AS "id", kind AS "kind", ip AS "ip", user_agent AS "userAgent", created_at AS "createdAt", last_seen_at AS "lastSeen",
			       expires_at AS "expiresAt", revoked_at AS "revokedAt", (revoked_at IS NULL AND expires_at > now()) AS "active"
			FROM sessions WHERE user_id = $1 ORDER BY last_seen_at DESC LIMIT 100`, []any{id}},
		{"ips", `
			SELECT i.ip AS "ip", i.seen_at AS "seenAt",
			       (SELECT count(*)::int FROM user_events e WHERE e.user_id = i.user_id AND e.ip = i.ip AND e.result <> 'ok') AS "failures",
			       (SELECT count(*)::int FROM sessions se WHERE se.user_id = i.user_id AND se.ip = i.ip) AS "sessions"
			FROM user_ips i WHERE i.user_id = $1 ORDER BY i.seen_at DESC LIMIT 100`, []any{id}},
		{"devices", `
			SELECT d.id::text AS "id", d.method AS "method", d.failures AS "failures", d.created_at AS "createdAt", d.last_used_at AS "lastUsed",
			       se.user_agent AS "userAgent", se.ip AS "ip"
			FROM unlock_devices d LEFT JOIN sessions se ON se.id = d.session_id WHERE d.user_id = $1 ORDER BY d.created_at DESC`, []any{id}},
		{"events", `
			SELECT e.id AS "id", e.kind AS "kind", e.result AS "result", e.ip AS "ip", e.user_agent AS "userAgent", e.details AS "details", e.at AS "at"
			FROM user_events e WHERE e.user_id = $1 OR (e.user_id IS NULL AND e.email = $2) ORDER BY e.at DESC LIMIT 300`, []any{id, email}},
		{"activity", `
			SELECT l.id AS "id", o.name AS "org", l.action AS "action", l.details AS "details", l.ip AS "ip", l.at AS "at"
			FROM access_log l JOIN orgs o ON o.id = l.org_id WHERE l.user_id = $1 ORDER BY l.at DESC LIMIT 150`, []any{id}},
		{"payments", `
			SELECT sale_id AS "saleId", plan AS "plan", recurrence AS "recurrence", amount_cents AS "amountCents", currency AS "currency", status AS "status", at AS "at"
			FROM payments WHERE lower(email) = lower($1) ORDER BY at DESC LIMIT 50`, []any{email}},
		{"invites", `
			SELECT i.id::text AS "id", o.name AS "org", i.role AS "role", i.expires_at AS "expiresAt", i.accepted_at AS "acceptedAt", i.created_at AS "createdAt"
			FROM invites i JOIN orgs o ON o.id = i.org_id WHERE lower(i.email) = lower($1) ORDER BY i.created_at DESC LIMIT 30`, []any{email}},
	}
	for _, p := range parts {
		v, err := maps(ctx, s.DB, p.sql, p.args...)
		if err != nil {
			return err
		}
		out[p.key] = v
	}
	p, err := loadPromo(ctx, s.DB, id)
	if err != nil {
		return err
	}
	out["promo"] = p
	return reply(w, 200, out)
}

func (s *Server) adminEvents(w http.ResponseWriter, r *http.Request) error {
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	if len(q) < 3 {
		return reply(w, 200, []any{})
	}
	v, err := maps(r.Context(), s.DB, `
		SELECT e.id AS "id", e.email AS "email", e.user_id::text AS "userId", e.kind AS "kind", e.result AS "result", e.ip AS "ip", e.user_agent AS "userAgent", e.at AS "at"
		FROM user_events e WHERE e.email ILIKE '%' || $1 || '%' OR e.ip = $1 ORDER BY e.at DESC LIMIT 100`, q)
	if err != nil {
		return err
	}
	return reply(w, 200, v)
}

func (s *Server) supportTarget(r *http.Request) (string, string, error) {
	id, err := pathID(r, "userId")
	if err != nil {
		return "", "", err
	}
	a, err := s.rootAccess(r)
	if err != nil {
		return "", "", err
	}
	var exists bool
	if err := s.DB.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM users WHERE id = $1)`, id).Scan(&exists); err != nil {
		return "", "", err
	}
	if !exists {
		return "", "", httpx.ErrNotFound
	}
	return id, a.email, nil
}

func (s *Server) adminSignOut(w http.ResponseWriter, r *http.Request) error {
	id, admin, err := s.supportTarget(r)
	if err != nil {
		return err
	}
	n, err := s.Sessions.Revoke(r.Context(), s.DB, id, sessions.RevokeOpts{Devices: true})
	if err != nil {
		return err
	}
	s.recordEvent(context.WithoutCancel(r.Context()), r, id, "", "", "support.sign_out", "ok", map[string]any{"by": admin, "sessions": n})
	return reply(w, 200, map[string]any{"ok": true, "count": n})
}

func (s *Server) adminResetUnlock(w http.ResponseWriter, r *http.Request) error {
	id, admin, err := s.supportTarget(r)
	if err != nil {
		return err
	}
	tag, err := s.DB.Exec(r.Context(), `DELETE FROM unlock_devices WHERE user_id = $1`, id)
	if err != nil {
		return err
	}
	s.recordEvent(context.WithoutCancel(r.Context()), r, id, "", "", "support.reset_unlock", "ok", map[string]any{"by": admin, "devices": tag.RowsAffected()})
	return reply(w, 200, map[string]any{"ok": true, "count": tag.RowsAffected()})
}

func (s *Server) adminDisable2fa(w http.ResponseWriter, r *http.Request) error {
	id, admin, err := s.supportTarget(r)
	if err != nil {
		return err
	}
	var b struct {
		Confirm string `json:"confirm"`
		Reason  string `json:"reason"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	ctx := r.Context()
	var email string
	if err := s.DB.QueryRow(ctx, `SELECT email FROM users WHERE id = $1`, id).Scan(&email); err != nil {
		return err
	}
	reason := strings.TrimSpace(b.Reason)
	if err := httpx.Require(strings.EqualFold(strings.TrimSpace(b.Confirm), email) && len(reason) >= 5 && len(reason) <= 500); err != nil {
		return err
	}
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `UPDATE users SET totp_secret = NULL, totp_pending = NULL, totp_last_step = NULL WHERE id = $1`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM totp_backup_codes WHERE user_id = $1`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM unlock_devices WHERE user_id = $1 AND method = 'totp'`, id); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	s.recordEvent(context.WithoutCancel(ctx), r, id, "", "", "support.disable_2fa", "ok", map[string]any{"by": admin, "reason": reason})
	return ok(w)
}

func (s *Server) adminOrgSupport(w http.ResponseWriter, r *http.Request) error {
	orgID, err := pathID(r, "orgId")
	if err != nil {
		return err
	}
	ctx := r.Context()
	out := map[string]any{}
	parts := []struct{ key, sql string }{
		{"members", `
			SELECT u.id::text AS "userId", u.email AS "email", m.role AS "role", m.status AS "status", m.joined_at AS "joinedAt", m.removed_at AS "removedAt",
			       u.totp_secret IS NOT NULL AS "twofa", u.recovery_created_at IS NOT NULL AS "recovery",
			       (SELECT max(last_seen_at) FROM sessions se WHERE se.user_id = u.id) AS "lastSeen",
			       (SELECT count(*)::int FROM user_events e WHERE e.user_id = u.id AND e.result <> 'ok' AND e.at > now() - interval '7 days') AS "failures7d"
			FROM org_members m JOIN users u ON u.id = m.user_id WHERE m.org_id = $1 ORDER BY m.status, m.joined_at`},
		{"invites", `
			SELECT i.id::text AS "id", i.email AS "email", i.role AS "role", i.created_at AS "createdAt", i.expires_at AS "expiresAt", i.accepted_at AS "acceptedAt",
			       (SELECT u.email FROM users u WHERE u.id = i.created_by) AS "createdBy"
			FROM invites i WHERE i.org_id = $1 ORDER BY i.created_at DESC LIMIT 50`},
		{"log", `
			SELECT l.id AS "id", u.email AS "email", l.action AS "action", l.details AS "details", l.ip AS "ip", l.at AS "at"
			FROM access_log l LEFT JOIN users u ON u.id = l.user_id WHERE l.org_id = $1 ORDER BY l.at DESC LIMIT 300`},
	}
	for _, p := range parts {
		v, err := maps(ctx, s.DB, p.sql, orgID)
		if err != nil {
			return err
		}
		out[p.key] = v
	}
	return reply(w, 200, out)
}
