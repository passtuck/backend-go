package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/passtuck/backend-go/internal/database"
	"github.com/passtuck/backend-go/internal/events"
	"github.com/passtuck/backend-go/internal/httpx"
	"github.com/passtuck/backend-go/internal/sessions"
)

const (
	banLetterMin  = 10
	banLetterMax  = 4000
	banMessageMax = 2000
)

func (s *Server) banRoutes(r *httpx.Router) {
	r.Handle("GET /api/ban", s.myBan, httpx.Banned(), httpx.Limit(120))
	r.Handle("POST /api/ban/messages", s.appealBan, httpx.Banned(), httpx.Limit(20), httpx.Body(16*1024))
	r.Handle("GET /api/admin/bans", s.admin(s.adminBans), httpx.Limit(120))
	r.Handle("POST /api/admin/users/{userId}/ban", s.admin(s.adminBan), httpx.Limit(20))
	r.Handle("GET /api/admin/users/{userId}/ban", s.admin(s.adminBanThread), httpx.Limit(240))
	r.Handle("PATCH /api/admin/users/{userId}/ban", s.admin(s.adminBanBackup), httpx.Limit(30))
	r.Handle("POST /api/admin/users/{userId}/ban/messages", s.admin(s.adminBanReply), httpx.Limit(60), httpx.Body(16*1024))
	r.Handle("POST /api/admin/users/{userId}/ban/decision", s.admin(s.adminBanDecision), httpx.Limit(20))
	r.Handle("DELETE /api/admin/users/{userId}/ban", s.admin(s.adminUnban), httpx.Limit(20))
}

func isBanned(err error) bool {
	e, ok := httpx.AsError(err)
	return ok && e.Code == "banned"
}

func (s *Server) banLogin(w http.ResponseWriter, r *http.Request, userID string, out map[string]any) error {
	token, err := s.Sessions.OpenBan(r.Context(), s.DB, r, userID)
	if err != nil {
		return err
	}
	out["error"] = "banned"
	out["token"] = token
	return reply(w, 403, out)
}

type banRecord struct {
	id, message, status string
	allowBackup         bool
	createdAt           time.Time
	closedAt            *time.Time
}

func currentBan(ctx context.Context, q database.Querier, userID string, includeLifted bool) (*banRecord, error) {
	var b banRecord
	err := q.QueryRow(ctx, `
		SELECT id, message, status, allow_backup, created_at, closed_at FROM bans
		WHERE user_id = $1 AND ($2 OR status <> 'lifted') ORDER BY created_at DESC LIMIT 1`, userID, includeLifted).
		Scan(&b.id, &b.message, &b.status, &b.allowBackup, &b.createdAt, &b.closedAt)
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &b, nil
}

func banThread(ctx context.Context, q database.Querier, banID string, forSupport bool) ([]map[string]any, int64, error) {
	rows, err := q.Query(ctx, `SELECT id, from_support, author, body, at FROM ban_messages WHERE ban_id = $1 ORDER BY id`, banID)
	if err != nil {
		return nil, 0, err
	}
	var last int64
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (map[string]any, error) {
		var (
			id      int64
			support bool
			author  string
			body    string
			at      time.Time
		)
		err := row.Scan(&id, &support, &author, &body, &at)
		last = id
		m := map[string]any{"id": id, "fromSupport": support, "body": body, "at": httpx.TimeOf(at)}
		if forSupport {
			m["author"] = author
		}
		return m, err
	})
	return list(out), last, err
}

func (b *banRecord) view(messages []map[string]any) map[string]any {
	return map[string]any{
		"id": b.id, "message": b.message, "status": b.status, "allowBackup": b.allowBackup,
		"createdAt": httpx.TimeOf(b.createdAt), "closedAt": httpx.NullTime(b.closedAt), "messages": messages,
	}
}

func (s *Server) myBan(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	b, err := currentBan(ctx, s.DB, me(r), false)
	if err != nil {
		return err
	}
	if b == nil {
		return httpx.Fail(404, "not_banned")
	}
	messages, _, err := banThread(ctx, s.DB, b.id, false)
	if err != nil {
		return err
	}
	return reply(w, 200, b.view(messages))
}

func messageText(raw string, max int) (string, error) {
	text := strings.TrimSpace(raw)
	return text, httpx.Require(text != "" && len([]rune(text)) <= max)
}

func (s *Server) appealBan(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		Text string `json:"text"`
	}
	if err := decode(r, &body); err != nil {
		return err
	}
	text, err := messageText(body.Text, banMessageMax)
	if err != nil {
		return err
	}
	ctx := r.Context()
	b, err := currentBan(ctx, s.DB, me(r), false)
	if err != nil {
		return err
	}
	if b == nil {
		return httpx.Fail(404, "not_banned")
	}
	if b.status != "open" {
		return httpx.Fail(409, "ban_closed")
	}
	if _, err := s.DB.Exec(ctx, `INSERT INTO ban_messages (ban_id, from_support, body) VALUES ($1, false, $2)`, b.id, text); err != nil {
		return err
	}
	s.Hub.User(events.SupportChannel, "support")
	return ok(w)
}

func (s *Server) adminBans(w http.ResponseWriter, r *http.Request) error {
	rows, err := s.DB.Query(r.Context(), `
		SELECT b.user_id, u.email, b.status, b.created_at,
		       COALESCE(last.body, b.message), COALESCE(last.from_support, true), COALESCE(last.at, b.created_at),
		       (SELECT count(*) FROM ban_messages x WHERE x.ban_id = b.id AND NOT x.from_support AND x.id > b.support_read_id)
		FROM bans b JOIN users u ON u.id = b.user_id
		LEFT JOIN LATERAL (SELECT body, from_support, at FROM ban_messages m WHERE m.ban_id = b.id ORDER BY id DESC LIMIT 1) last ON true
		WHERE b.status <> 'lifted'
		ORDER BY COALESCE(last.at, b.created_at) DESC LIMIT 300`)
	if err != nil {
		return err
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (map[string]any, error) {
		var (
			userID, email, status, last string
			lastSupport                 bool
			created, at                 time.Time
			unread                      int64
		)
		err := row.Scan(&userID, &email, &status, &created, &last, &lastSupport, &at, &unread)
		return map[string]any{"userId": userID, "email": email, "status": status, "createdAt": httpx.TimeOf(created),
			"last": last, "lastFromSupport": lastSupport, "at": httpx.TimeOf(at), "unread": unread}, err
	})
	if err != nil {
		return err
	}
	return reply(w, 200, list(out))
}

func (s *Server) adminBan(w http.ResponseWriter, r *http.Request) error {
	id, email, admin, err := s.moderationTarget(r)
	if err != nil {
		return err
	}
	var body struct {
		Message     string `json:"message"`
		Reason      string `json:"reason"`
		AllowBackup bool   `json:"allowBackup"`
	}
	if err := decode(r, &body); err != nil {
		return err
	}
	letter := strings.TrimSpace(body.Message)
	if letter == "" {
		letter = strings.TrimSpace(body.Reason)
	}
	if err := httpx.Require(len([]rune(letter)) >= banLetterMin && len([]rune(letter)) <= banLetterMax); err != nil {
		return err
	}
	note := []rune(letter)
	if len(note) > 500 {
		note = note[:500]
	}
	ctx := r.Context()
	var n int
	err = s.DB.Tx(ctx, func(tx pgx.Tx) error {
		existing, err := currentBan(ctx, tx, id, false)
		if err != nil {
			return err
		}
		if existing != nil {
			return httpx.Fail(409, "already_banned")
		}
		if _, err := tx.Exec(ctx, `INSERT INTO bans (user_id, message, allow_backup, created_by) VALUES ($1, $2, $3, $4)`, id, letter, body.AllowBackup, admin); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE users SET banned_at = now(), banned_reason = $2 WHERE id = $1`, id, string(note)); err != nil {
			return err
		}
		n, err = s.Sessions.Revoke(ctx, tx, id, sessions.RevokeOpts{})
		return err
	})
	if err != nil {
		return err
	}
	s.recordEvent(context.WithoutCancel(ctx), r, id, email, "", "support.ban", "ok", map[string]any{"by": admin, "reason": string(note), "backup": body.AllowBackup, "sessions": n})
	s.Hub.User(events.SupportChannel, "support")
	return ok(w)
}

func (s *Server) adminBanThread(w http.ResponseWriter, r *http.Request) error {
	id, _, err := s.supportTarget(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	b, err := currentBan(ctx, s.DB, id, true)
	if err != nil {
		return err
	}
	if b == nil {
		return reply(w, 200, map[string]any{"ban": nil})
	}
	messages, last, err := banThread(ctx, s.DB, b.id, true)
	if err != nil {
		return err
	}
	if tag, _ := s.DB.Exec(ctx, `UPDATE bans SET support_read_id = $2 WHERE id = $1 AND support_read_id < $2`, b.id, last); tag.RowsAffected() > 0 {
		s.Hub.User(events.SupportChannel, "support")
	}
	return reply(w, 200, map[string]any{"ban": b.view(messages)})
}

func (s *Server) adminBanBackup(w http.ResponseWriter, r *http.Request) error {
	id, email, admin, err := s.moderationTarget(r)
	if err != nil {
		return err
	}
	var body struct {
		AllowBackup bool `json:"allowBackup"`
	}
	if err := decode(r, &body); err != nil {
		return err
	}
	tag, err := s.DB.Exec(r.Context(), `UPDATE bans SET allow_backup = $2 WHERE user_id = $1 AND status <> 'lifted'`, id, body.AllowBackup)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return httpx.Fail(404, "not_banned")
	}
	if err := s.Sessions.ForgetUser(r.Context(), id); err != nil {
		return err
	}
	s.recordEvent(context.WithoutCancel(r.Context()), r, id, email, "", "support.ban_backup", "ok", map[string]any{"by": admin, "backup": body.AllowBackup})
	s.Hub.User(id, "ban")
	return ok(w)
}

func (s *Server) adminBanReply(w http.ResponseWriter, r *http.Request) error {
	id, admin, err := s.supportTarget(r)
	if err != nil {
		return err
	}
	var body struct {
		Text string `json:"text"`
	}
	if err := decode(r, &body); err != nil {
		return err
	}
	text, err := messageText(body.Text, banMessageMax)
	if err != nil {
		return err
	}
	ctx := r.Context()
	b, err := currentBan(ctx, s.DB, id, false)
	if err != nil {
		return err
	}
	if b == nil {
		return httpx.Fail(404, "not_banned")
	}
	if b.status != "open" {
		return httpx.Fail(409, "ban_closed")
	}
	if _, err := s.DB.Exec(ctx, `INSERT INTO ban_messages (ban_id, from_support, author, body) VALUES ($1, true, $2, $3)`, b.id, admin, text); err != nil {
		return err
	}
	s.Hub.User(events.SupportChannel, "support")
	s.Hub.User(id, "ban")
	return ok(w)
}

func (s *Server) adminBanDecision(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		Decision string `json:"decision"`
		Note     string `json:"note"`
	}
	if err := decode(r, &body); err != nil {
		return err
	}
	note := strings.TrimSpace(body.Note)
	if err := httpx.Require(httpx.OneOf(body.Decision, "final", "lift") && len([]rune(note)) <= banMessageMax); err != nil {
		return err
	}
	return s.closeBan(w, r, body.Decision, note)
}

func (s *Server) adminUnban(w http.ResponseWriter, r *http.Request) error {
	return s.closeBan(w, r, "lift", "")
}

func (s *Server) closeBan(w http.ResponseWriter, r *http.Request, decision, note string) error {
	id, email, admin, err := s.moderationTarget(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	err = s.DB.Tx(ctx, func(tx pgx.Tx) error {
		b, err := currentBan(ctx, tx, id, false)
		if err != nil {
			return err
		}
		if b == nil && decision == "final" {
			return httpx.Fail(404, "not_banned")
		}
		if b != nil && decision == "final" && b.status == "final" {
			return httpx.Fail(409, "ban_closed")
		}
		if b != nil && note != "" {
			if _, err := tx.Exec(ctx, `INSERT INTO ban_messages (ban_id, from_support, author, body) VALUES ($1, true, $2, $3)`, b.id, admin, note); err != nil {
				return err
			}
		}
		status := "final"
		if decision == "lift" {
			status = "lifted"
		}
		if b != nil {
			if _, err := tx.Exec(ctx, `UPDATE bans SET status = $2, closed_by = $3, closed_at = now() WHERE id = $1`, b.id, status, admin); err != nil {
				return err
			}
		}
		if decision != "lift" {
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE users SET banned_at = NULL, banned_reason = '' WHERE id = $1`, id); err != nil {
			return err
		}
		_, err = s.Sessions.Revoke(ctx, tx, id, sessions.RevokeOpts{})
		return err
	})
	if err != nil {
		return err
	}
	kind := "support.ban_final"
	if decision == "lift" {
		kind = "support.unban"
	}
	s.recordEvent(context.WithoutCancel(ctx), r, id, email, "", kind, "ok", map[string]any{"by": admin, "note": note})
	s.Hub.User(events.SupportChannel, "support")
	s.Hub.User(id, "ban")
	return ok(w)
}
