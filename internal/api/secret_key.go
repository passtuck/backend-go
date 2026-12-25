package api

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"

	"github.com/jackc/pgx/v5"
	"github.com/passtuck/backend-go/internal/httpx"
	"github.com/passtuck/backend-go/internal/security"
)

var secretKeyIDRe = regexp.MustCompile(`^[A-Z0-9]{6}$`)

func validSecretKeyID(id *string) bool { return id == nil || secretKeyIDRe.MatchString(*id) }

const (
	secretKeyAlphabet = "ABCDEFGHJKMNPQRSTVWXYZ0123456789"
	decoyShare        = 64
)

func (s *Server) decoySecretKeyID(email string) *string {
	sum := s.preloginMAC("secret-key|" + email)
	if sum[0] >= decoyShare {
		return nil
	}
	id := make([]byte, 6)
	for i := range id {
		id[i] = secretKeyAlphabet[sum[i+1]%32]
	}
	text := string(id)
	return &text
}

func (s *Server) credentials(w http.ResponseWriter, r *http.Request) error {
	var (
		salt             string
		kdf              json.RawMessage
		keyID, protected *string
	)
	err := s.DB.QueryRow(r.Context(), `
		SELECT kdf_salt, kdf_params, secret_key_id, protected_secret_key FROM users WHERE id = $1`, me(r)).
		Scan(&salt, &kdf, &keyID, &protected)
	if err == pgx.ErrNoRows {
		return httpx.ErrUnauthorized
	}
	if err != nil {
		return err
	}
	return reply(w, 200, map[string]any{
		"salt":               salt,
		"kdf":                kdf,
		"secretKeyId":        keyID,
		"protectedSecretKey": protected,
	})
}

func (s *Server) checkCredentials(w http.ResponseWriter, r *http.Request) error {
	var b struct {
		AuthHash string `json:"authHash"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(httpx.IsB64(b.AuthHash)); err != nil {
		return err
	}
	var stored, protectedKey string
	err := s.DB.QueryRow(r.Context(), `SELECT auth_hash, protected_key FROM users WHERE id = $1`, me(r)).Scan(&stored, &protectedKey)
	if err == pgx.ErrNoRows {
		return httpx.ErrUnauthorized
	}
	if err != nil {
		return err
	}
	if err := s.verifyPassword(r, b.AuthHash, stored, "invalid_password"); err != nil {
		if he, ok := httpx.AsError(err); ok {
			s.recordEvent(context.WithoutCancel(r.Context()), r, me(r), "", "", "password.check", he.Code, nil)
		}
		return err
	}
	return reply(w, 200, map[string]any{"protectedKey": protectedKey})
}

func (s *Server) setSecretKey(w http.ResponseWriter, r *http.Request) error {
	var b struct {
		AuthHash           string           `json:"authHash"`
		NewAuthHash        string           `json:"newAuthHash"`
		Salt               string           `json:"salt"`
		KDF                httpx.KDF        `json:"kdf"`
		ProtectedKey       string           `json:"protectedKey"`
		SecretKeyID        optional[string] `json:"secretKeyId"`
		ProtectedSecretKey optional[string] `json:"protectedSecretKey"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	keyID, wrapped := b.SecretKeyID.Value, b.ProtectedSecretKey.Value
	if err := httpx.Require(httpx.IsB64(b.AuthHash) && httpx.IsB64(b.NewAuthHash) && httpx.IsB64(b.Salt) && b.KDF.Valid() &&
		httpx.IsSmallCipher(b.ProtectedKey) && validSecretKeyID(keyID) &&
		b.SecretKeyID.Set && b.ProtectedSecretKey.Set && (keyID == nil) == (wrapped == nil) &&
		(wrapped == nil || httpx.IsSmallCipher(*wrapped))); err != nil {
		return err
	}
	if keyID != nil && s.Config.SecretKeyOff {
		return httpx.Fail(403, "secret_key_unavailable")
	}
	ctx := r.Context()
	var (
		stored            string
		recovery, enabled bool
	)
	err := s.DB.QueryRow(ctx, `SELECT auth_hash, recovery_key IS NOT NULL, secret_key_id IS NOT NULL FROM users WHERE id = $1`, me(r)).Scan(&stored, &recovery, &enabled)
	if err == pgx.ErrNoRows {
		return httpx.ErrUnauthorized
	}
	if err != nil {
		return err
	}
	if err := s.verifyPassword(r, b.AuthHash, stored, "invalid_password"); err != nil {
		return err
	}
	if keyID != nil && !recovery {
		return httpx.Fail(409, "recovery_required")
	}
	if keyID == nil && !enabled {
		return httpx.Fail(409, "secret_key_changed")
	}
	next, err := security.HashSecret(b.NewAuthHash)
	if err != nil {
		return err
	}
	kdf, _ := json.Marshal(b.KDF)
	tag, err := s.DB.Exec(ctx, `
		UPDATE users SET kdf_salt = $2, kdf_params = $3, auth_hash = $4, protected_key = $5, secret_key_id = $6, protected_secret_key = $7
		WHERE id = $1 AND auth_hash = $8 AND ($6::text IS NULL OR recovery_key IS NOT NULL)`,
		me(r), b.Salt, kdf, next, b.ProtectedKey, keyID, wrapped, stored)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return httpx.Fail(409, "secret_key_changed")
	}
	return ok(w)
}
