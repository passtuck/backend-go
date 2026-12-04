package api

import (
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/passtuck/backend-go/internal/httpx"
	"github.com/passtuck/backend-go/internal/security"
	"github.com/passtuck/backend-go/internal/telegram"
)

func (s *Server) telegramRoutes(r *httpx.Router) {
	r.Handle("GET /api/telegram", s.telegramStatus)
	r.Handle("POST /api/telegram/link", s.track("telegram.code", s.telegramCode), httpx.Limit(10))
	r.Handle("DELETE /api/telegram", s.track("telegram.unlink", s.telegramUnlink), httpx.Limit(10))
}

func (s *Server) telegramStatus(w http.ResponseWriter, r *http.Request) error {
	bot := s.Telegram.Username()
	out := map[string]any{"available": bot != "", "bot": bot, "linked": false}
	var username string
	var phone *string
	var at time.Time
	err := s.DB.QueryRow(r.Context(), `
		SELECT t.username, c.phone, t.linked_at FROM telegram_links t
		LEFT JOIN telegram_contacts c ON c.tg_user_id = t.tg_user_id
		WHERE t.user_id = $1`, me(r)).Scan(&username, &phone, &at)
	if errors.Is(err, pgx.ErrNoRows) {
		return reply(w, 200, out)
	}
	if err != nil {
		return err
	}
	out["linked"] = true
	out["username"] = username
	out["linkedAt"] = httpx.TimeOf(at)
	if phone != nil {
		out["phone"] = telegram.MaskPhone(*phone)
	}
	return reply(w, 200, out)
}

func (s *Server) telegramCode(w http.ResponseWriter, r *http.Request) error {
	bot := s.Telegram.Username()
	if bot == "" {
		return httpx.Fail(503, "telegram_unavailable")
	}
	ctx := r.Context()
	code := telegram.NewCode()
	expires := time.Now().Add(telegram.CodeTTL)
	if _, err := s.DB.Exec(ctx, `DELETE FROM telegram_link_codes WHERE user_id = $1 OR expires_at < now()`, me(r)); err != nil {
		return err
	}
	if _, err := s.DB.Exec(ctx, `INSERT INTO telegram_link_codes (code_hash, user_id, expires_at) VALUES ($1, $2, $3)`, security.HashToken(code), me(r), expires); err != nil {
		return err
	}
	return reply(w, 200, map[string]any{
		"code":      code[:4] + "-" + code[4:],
		"url":       "https://t.me/" + bot + "?start=link_" + code,
		"bot":       bot,
		"expiresAt": httpx.TimeOf(expires),
	})
}

func (s *Server) telegramUnlink(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	s.Telegram.Notify(ctx, me(r), "Telegram відв’язано від акаунта Passtuck у застосунку. Щоб підключити знову, натисніть /start.")
	if _, err := s.DB.Exec(ctx, `DELETE FROM telegram_links WHERE user_id = $1`, me(r)); err != nil {
		return err
	}
	return ok(w)
}
