package api

import (
	"encoding/json"
	"net/http"

	"github.com/passtuck/backend-go/internal/httpx"
)

func (s *Server) extensionRoutes(r *httpx.Router) {
	r.Handle("POST /api/sessions/extension", s.createExtensionSession, httpx.Limit(10))
}

func (s *Server) createExtensionSession(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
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
	token, err := s.Sessions.Open(ctx, s.DB, r, me(r), "extension", nil)
	if err != nil {
		return err
	}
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
