package api

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/passtuck/backend-go/internal/events"
	"github.com/passtuck/backend-go/internal/httpx"
)

func (s *Server) chatRoutes(r *httpx.Router) {
	r.Handle("GET /api/admin/chats", s.admin(s.chatList), httpx.Limit(120))
	r.Handle("GET /api/admin/chats/events", s.admin(func(w http.ResponseWriter, r *http.Request) error { return s.stream(w, r, events.SupportChannel) }), httpx.Limit(60))
	r.Handle("GET /api/admin/chats/{chat}", s.admin(s.chatMessages), httpx.Limit(240))
	r.Handle("POST /api/admin/chats/{chat}", s.admin(s.chatReply), httpx.Limit(60))
}

func (s *Server) chatList(w http.ResponseWriter, r *http.Request) error {
	rows, err := s.DB.Query(r.Context(), `
		SELECT m.chat_id, COALESCE(c.first_name, ''), COALESCE(c.username, ''), COALESCE(c.phone, ''), COALESCE(u.email, ''),
		       last.body, last.from_support, last.at,
		       (SELECT count(*) FROM telegram_messages x WHERE x.chat_id = m.chat_id AND NOT x.from_support AND x.id > COALESCE(c.support_read_id, 0))
		FROM (SELECT chat_id, max(id) AS id FROM telegram_messages GROUP BY chat_id) m
		JOIN telegram_messages last ON last.id = m.id
		LEFT JOIN telegram_contacts c ON c.tg_user_id = m.chat_id
		LEFT JOIN telegram_links t ON t.tg_user_id = m.chat_id
		LEFT JOIN users u ON u.id = t.user_id
		ORDER BY m.id DESC LIMIT 300`)
	if err != nil {
		return err
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (map[string]any, error) {
		var chat, unread int64
		var name, username, phone, email, body string
		var mine bool
		var at time.Time
		err := row.Scan(&chat, &name, &username, &phone, &email, &body, &mine, &at, &unread)
		return map[string]any{"chat": strconv.FormatInt(chat, 10), "name": name, "username": username, "phone": phone, "email": email,
			"last": body, "lastMine": mine, "at": httpx.TimeOf(at), "unread": unread}, err
	})
	if err != nil {
		return err
	}
	return reply(w, 200, list(out))
}

func chatID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("chat"), 10, 64)
	if err != nil || id <= 0 {
		return 0, httpx.ErrInvalidRequest
	}
	return id, nil
}

func (s *Server) chatMessages(w http.ResponseWriter, r *http.Request) error {
	chat, err := chatID(r)
	if err != nil {
		return err
	}
	rows, err := s.DB.Query(r.Context(), `
		SELECT id, from_support, author, body, at FROM (
			SELECT * FROM telegram_messages WHERE chat_id = $1 ORDER BY id DESC LIMIT 500) m ORDER BY id`, chat)
	if err != nil {
		return err
	}
	var last int64
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (map[string]any, error) {
		var id int64
		var mine bool
		var author, body string
		var at time.Time
		err := row.Scan(&id, &mine, &author, &body, &at)
		last = id
		return map[string]any{"id": id, "mine": mine, "author": author, "body": body, "at": httpx.TimeOf(at)}, err
	})
	if err != nil {
		return err
	}
	if tag, _ := s.DB.Exec(r.Context(), `UPDATE telegram_contacts SET support_read_id = $2 WHERE tg_user_id = $1 AND support_read_id < $2`, chat, last); tag.RowsAffected() > 0 {
		s.Hub.User(events.SupportChannel, "support")
	}
	return reply(w, 200, list(out))
}

func (s *Server) chatReply(w http.ResponseWriter, r *http.Request) error {
	chat, err := chatID(r)
	if err != nil {
		return err
	}
	var body struct {
		Text string `json:"text"`
	}
	if err := decode(r, &body); err != nil {
		return err
	}
	text := strings.TrimSpace(body.Text)
	if text == "" || len([]rune(text)) > 3500 {
		return httpx.ErrInvalidRequest
	}
	var known bool
	_ = s.DB.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM telegram_messages WHERE chat_id = $1)`, chat).Scan(&known)
	if !known {
		return httpx.Fail(404, "not_found")
	}
	a, err := s.rootAccess(r)
	if err != nil {
		return err
	}
	if err := s.Telegram.Reply(r.Context(), chat, a.email, text); err != nil {
		s.Log.Warn("telegram support reply", "error", err)
		return httpx.Fail(502, "telegram_failed")
	}
	return reply(w, 200, map[string]any{"ok": true})
}
