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
	r.Handle("POST /api/unlock-devices", s.track("unlock.add", s.createUnlockDevice), httpx.Limit(20))
	r.Handle("DELETE /api/unlock-devices/{id}", s.track("unlock.remove", s.deleteUnlockDevice))
	r.Handle("POST /api/unlock-devices/{id}/challenge", s.unlockChallenge, httpx.Public(), httpx.Limit(15))
	r.Handle("POST /api/unlock-devices/{id}/unlock", s.track("unlock", s.unlockDevice), httpx.Public(), httpx.Limit(15))
}

type passkeyBody struct {
	CredentialID string `json:"credentialId"`
	PublicKey    string `json:"publicKey"`
	Alg          int    `json:"alg"`
	ClientData   string `json:"clientData"`
	AuthData     string `json:"authData"`
	Signature    string `json:"signature"`
}

func b64u(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

func (s *Server) unlockChallenge(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	challenge := base64.RawURLEncoding.EncodeToString(raw)
	tag, err := s.DB.Exec(r.Context(), `UPDATE unlock_devices SET challenge = $2, challenge_at = now() WHERE id = $1 AND method = 'passkey'`, id, challenge)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return httpx.Fail(404, "unlock_revoked")
	}
	return reply(w, 200, map[string]any{"challenge": challenge})
}

func (s *Server) createUnlockDevice(w http.ResponseWriter, r *http.Request) error {
	var b struct {
		Method  string       `json:"method"`
		PIN     *string      `json:"pin"`
		Passkey *passkeyBody `json:"passkey"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(httpx.OneOf(b.Method, "none", "pin", "totp", "passkey") && (b.Method != "pin" || (b.PIN != nil && pinRe.MatchString(*b.PIN))) && (b.Method != "passkey" || b.Passkey != nil)); err != nil {
		return err
	}
	var credID, credOrigin *string
	var credKey []byte
	var credAlg *int
	if b.Method == "passkey" {
		cd, err1 := b64u(b.Passkey.ClientData)
		key, err2 := b64u(b.Passkey.PublicKey)
		cid, err3 := b64u(b.Passkey.CredentialID)
		if err1 != nil || err2 != nil || err3 != nil || len(cid) == 0 || len(cid) > 1023 {
			return httpx.Fail(400, "invalid_passkey")
		}
		origin, _, err := security.ParseClientData(cd, "webauthn.create")
		if err != nil || origin != r.Header.Get("Origin") || security.ParsePasskeyKey(key, b.Passkey.Alg) != nil {
			return httpx.Fail(400, "invalid_passkey")
		}
		credID, credOrigin, credKey, credAlg = &b.Passkey.CredentialID, &origin, key, &b.Passkey.Alg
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
		INSERT INTO unlock_devices (user_id, method, secret, pin_hash, session_id, credential_id, credential_key, credential_alg, credential_origin, label)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, (SELECT label FROM sessions WHERE id = $5)) RETURNING id`,
		me(r), b.Method, secret, pinHash, httpx.SessionID(r), credID, credKey, credAlg, credOrigin).Scan(&id); err != nil {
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
		PIN     *string      `json:"pin"`
		Code    *string      `json:"code"`
		Secret  *string      `json:"secret"`
		Passkey *passkeyBody `json:"passkey"`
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
		credKey                                                                           []byte
		credAlg                                                                           *int
		credOrigin                                                                        *string
		signCount                                                                         int64
	}
	err = s.DB.QueryRow(ctx, `
		SELECT d.user_id, d.method, d.secret, d.pin_hash, d.failures,
		       u.email, u.kdf_salt, u.kdf_params, u.protected_key, u.public_key, u.protected_private_key,
		       u.totp_secret, u.totp_last_step, u.locale,
		       d.credential_key, d.credential_alg, d.credential_origin, d.sign_count
		FROM unlock_devices d JOIN users u ON u.id = d.user_id WHERE d.id = $1`, id).
		Scan(&d.userID, &d.method, &d.secret, &d.pinHash, &d.failures, &d.email, &d.salt, &d.kdf, &d.protectedKey, &d.publicKey,
			&d.protectedPrivateKey, &d.totpSecret, &d.lastStep, &d.locale, &d.credKey, &d.credAlg, &d.credOrigin, &d.signCount)
	if err == pgx.ErrNoRows {
		return httpx.Fail(404, "unlock_revoked")
	}
	if err != nil {
		return err
	}
	if d.totpSecret, err = s.openTOTP(d.userID, d.totpSecret); err != nil {
		return err
	}
	revoke := func() error {
		if _, err := s.DB.Exec(ctx, `DELETE FROM unlock_devices WHERE id = $1`, id); err != nil {
			return err
		}
		return httpx.Fail(401, "unlock_revoked")
	}
	if d.method == "pin" || d.method == "totp" {
		var reserved int
		err := s.DB.QueryRow(ctx, `UPDATE unlock_devices SET failures = failures + 1 WHERE id = $1 AND failures < $2 RETURNING failures`, id, maxUnlockFailures).Scan(&reserved)
		if err == pgx.ErrNoRows {
			return revoke()
		}
		if err != nil {
			return err
		}
		d.failures = reserved - 1
	}
	var (
		valid bool
		step  *int64
		count *int64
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
	case "passkey":
		if b.Passkey == nil || d.credKey == nil || d.credAlg == nil || d.credOrigin == nil {
			break
		}
		cd, err1 := b64u(b.Passkey.ClientData)
		ad, err2 := b64u(b.Passkey.AuthData)
		sig, err3 := b64u(b.Passkey.Signature)
		if err1 != nil || err2 != nil || err3 != nil {
			break
		}
		origin, challenge, err := security.ParseClientData(cd, "webauthn.get")
		if err != nil || origin != *d.credOrigin || challenge == "" {
			break
		}
		tag, err := s.DB.Exec(ctx, `UPDATE unlock_devices SET challenge = NULL WHERE id = $1 AND challenge = $2 AND challenge_at > now() - interval '2 minutes'`, id, challenge)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			break
		}
		n, err := security.VerifyAssertion(d.credKey, *d.credAlg, origin, ad, cd, sig)
		if err == nil && (n == 0 && d.signCount == 0 || int64(n) > d.signCount) {
			c := int64(n)
			valid, count = true, &c
		}
	}
	if !valid {
		if d.method == "none" {
			return httpx.Fail(401, "unlock_revoked")
		}
		if d.method == "passkey" {
			return httpx.Fail(401, "invalid_passkey")
		}
		if d.failures+1 >= maxUnlockFailures {
			return revoke()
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
	if count != nil {
		if _, err := s.DB.Exec(ctx, `UPDATE unlock_devices SET sign_count = $2 WHERE id = $1`, id, *count); err != nil {
			return err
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
