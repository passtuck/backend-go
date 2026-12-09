package api

import (
	"encoding/json"
	"net/http"

	"github.com/passtuck/backend-go/internal/httpx"
	"github.com/passtuck/backend-go/internal/sessions"
)

func (s *Server) extensionRoutes(r *httpx.Router) {
	r.Handle("POST /api/sessions/extension", s.createExtensionSession, httpx.Limit(10))
	r.Handle("PUT /api/sessions/current/key", s.setSessionKey, httpx.Limit(20))
	r.Handle("GET /api/sessions/current/key", s.sessionKey, httpx.Limit(30))
}

const extensionLinkedNotice = "🧩 До вашого акаунта Passtuck щойно підключили розширення для браузера.\n\n" +
	"Якщо це були не ви — відкрийте «Налаштування» → «Безпека», завершіть невідомі сеанси й змініть майстер-пароль."

func (s *Server) createExtensionSession(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var kind string
	if err := s.DB.QueryRow(ctx, `SELECT kind FROM sessions WHERE id = $1 AND user_id = $2`, httpx.SessionID(r), me(r)).Scan(&kind); err != nil {
		return err
	}
	if kind == sessions.ExtensionKind {
		return httpx.ErrForbidden
	}
	var u struct {
		email, salt, protectedKey, publicKey, protectedPrivateKey string
		locale                                                    *string
		kdf                                                       json.RawMessage
	}
	if err := s.DB.QueryRow(ctx, `
		SELECT email, kdf_salt, kdf_params, protected_key, public_key, protected_private_key, locale FROM users WHERE id = $1`, me(r)).
		Scan(&u.email, &u.salt, &u.kdf, &u.protectedKey, &u.publicKey, &u.protectedPrivateKey, &u.locale); err != nil {
		return err
	}
	token, err := s.Sessions.Open(ctx, s.DB, r, me(r), sessions.ExtensionKind, nil)
	if err != nil {
		return err
	}
	s.Telegram.Notify(ctx, me(r), extensionLinkedNotice)
	return reply(w, 200, map[string]any{
		"token":               token,
		"userId":              me(r),
		"email":               u.email,
		"salt":                u.salt,
		"kdf":                 u.kdf,
		"protectedKey":        u.protectedKey,
		"publicKey":           u.publicKey,
		"protectedPrivateKey": u.protectedPrivateKey,
		"locale":              u.locale,
	})
}

func (s *Server) setSessionKey(w http.ResponseWriter, r *http.Request) error {
	var b struct {
		Key string `json:"key"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(len(b.Key) == 44 && httpx.IsB64(b.Key)); err != nil {
		return err
	}
	if _, err := s.DB.Exec(r.Context(), `UPDATE sessions SET client_key = $1 WHERE id = $2 AND user_id = $3`, b.Key, httpx.SessionID(r), me(r)); err != nil {
		return err
	}
	return ok(w)
}

func (s *Server) sessionKey(w http.ResponseWriter, r *http.Request) error {
	var key *string
	if err := s.DB.QueryRow(r.Context(), `SELECT client_key FROM sessions WHERE id = $1 AND user_id = $2`, httpx.SessionID(r), me(r)).Scan(&key); err != nil {
		return err
	}
	if key == nil {
		return httpx.ErrNotFound
	}
	return reply(w, 200, map[string]any{"key": *key})
}
