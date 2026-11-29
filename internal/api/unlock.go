package api

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"regexp"

	"github.com/jackc/pgx/v5"
	"github.com/passtuck/backend-go/internal/httpx"
	"github.com/passtuck/backend-go/internal/security"
)

const maxUnlockFailures = 3

var (
	pinRe          = regexp.MustCompile(`^\d{4,8}$`)
	deviceSecretRe = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`)
)

func (s *Server) unlockRoutes(r *httpx.Router) {
	r.Handle("POST /api/unlock-devices", s.createUnlockDevice, httpx.Limit(20))
	r.Handle("DELETE /api/unlock-devices/{id}", s.deleteUnlockDevice)
	r.Handle("POST /api/unlock-devices/{id}/unlock", s.unlockDevice, httpx.Public(), httpx.Limit(15))
}

func (s *Server) createUnlockDevice(w http.ResponseWriter, r *http.Request) error {
	var b struct {
		Method string  `json:"method"`
		PIN    *string `json:"pin"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(httpx.OneOf(b.Method, "none", "pin", "totp") && (b.Method != "pin" || (b.PIN != nil && pinRe.MatchString(*b.PIN)))); err != nil {
		return err
	}
	ctx := r.Context()
	if b.Method == "totp" {
		var tfa bool
		if err := s.DB.QueryRow(ctx, `SELECT totp_secret IS NOT NULL FROM users WHERE id = $1`, me(r)).Scan(&tfa); err != nil {
			return err
		}
		if !tfa {
			return httpx.Fail(400, "totp_not_enabled")
		}
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	secret := base64.StdEncoding.EncodeToString(raw)
	var pinHash *string
	if b.Method == "pin" {
		h, err := security.HashSecret(*b.PIN)
		if err != nil {
			return err
		}
		pinHash = &h
	}
	var id string
	if err := s.DB.QueryRow(ctx, `
		INSERT INTO unlock_devices (user_id, method, secret, pin_hash, session_id) VALUES ($1, $2, $3, $4, $5) RETURNING id`,
		me(r), b.Method, secret, pinHash, httpx.SessionID(r)).Scan(&id); err != nil {
		return err
	}
	return reply(w, 200, map[string]any{"id": id, "secret": secret})
}

func (s *Server) deleteUnlockDevice(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	if _, err := s.DB.Exec(r.Context(), `DELETE FROM unlock_devices WHERE id = $1 AND user_id = $2`, id, me(r)); err != nil {
		return err
	}
	return ok(w)
}

func (s *Server) unlockDevice(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var b struct {
		PIN    *string `json:"pin"`
		Code   *string `json:"code"`
		Secret *string `json:"secret"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require((b.PIN == nil || pinRe.MatchString(*b.PIN)) && (b.Secret == nil || deviceSecretRe.MatchString(*b.Secret))); err != nil {
		return err
	}
	ctx := r.Context()
	var d struct {
		userID, method, secret, email, salt, protectedKey, publicKey, protectedPrivateKey string
		pinHash, totpSecret, locale                                                       *string
		failures                                                                          int
		lastStep                                                                          *int64
		kdf                                                                               json.RawMessage
	}
	err = s.DB.QueryRow(ctx, `
		SELECT d.user_id, d.method, d.secret, d.pin_hash, d.failures,
		       u.email, u.kdf_salt, u.kdf_params, u.protected_key, u.public_key, u.protected_private_key,
		       u.totp_secret, u.totp_last_step, u.locale
		FROM unlock_devices d JOIN users u ON u.id = d.user_id WHERE d.id = $1`, id).
		Scan(&d.userID, &d.method, &d.secret, &d.pinHash, &d.failures, &d.email, &d.salt, &d.kdf, &d.protectedKey, &d.publicKey,
			&d.protectedPrivateKey, &d.totpSecret, &d.lastStep, &d.locale)
	if err == pgx.ErrNoRows {
		return httpx.Fail(404, "unlock_revoked")
	}
	if err != nil {
		return err
	}
	revoke := func() error {
		if _, err := s.DB.Exec(ctx, `DELETE FROM unlock_devices WHERE id = $1`, id); err != nil {
			return err
		}
		return httpx.Fail(401, "unlock_revoked")
	}
	var (
		valid bool
		step  *int64
	)
	switch d.method {
	case "none":
		valid = b.Secret != nil && subtle.ConstantTimeCompare([]byte(*b.Secret), []byte(d.secret)) == 1
	case "pin":
		valid = b.PIN != nil && d.pinHash != nil && security.VerifySecret(*b.PIN, *d.pinHash)
	case "totp":
		if d.totpSecret == nil {
			return revoke()
		}
		if b.Code != nil {
			if st, ok := security.CheckTOTP(*d.totpSecret, *b.Code, d.lastStep); ok {
				valid, step = true, &st
			}
		}
	}
	if !valid {
		if d.method == "none" {
			return httpx.Fail(401, "unlock_revoked")
		}
		if d.failures+1 >= maxUnlockFailures {
			return revoke()
		}
		if _, err := s.DB.Exec(ctx, `UPDATE unlock_devices SET failures = $2 WHERE id = $1`, id, d.failures+1); err != nil {
			return err
		}
		if d.method == "pin" {
			return httpx.Fail(401, "invalid_pin")
		}
		return httpx.Fail(401, "invalid_totp")
	}
	if step != nil {
		tag, err := s.DB.Exec(ctx, `UPDATE users SET totp_last_step = $1 WHERE id = $2 AND (totp_last_step IS NULL OR totp_last_step < $1)`, *step, d.userID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return httpx.Fail(401, "invalid_totp")
		}
	}
	if _, err := s.DB.Exec(ctx, `UPDATE unlock_devices SET failures = 0, last_used_at = now() WHERE id = $1`, id); err != nil {
		return err
	}
	token, err := s.Sessions.Open(ctx, s.DB, r, d.userID, "unlock", &id)
	if err != nil {
		return err
	}
	return reply(w, 200, map[string]any{
		"secret":              d.secret,
		"token":               token,
		"userId":              d.userID,
		"email":               d.email,
		"salt":                d.salt,
		"kdf":                 d.kdf,
		"protectedKey":        d.protectedKey,
		"publicKey":           d.publicKey,
		"protectedPrivateKey": d.protectedPrivateKey,
		"locale":              d.locale,
		"attemptsLeft":        maxUnlockFailures,
	})
}
