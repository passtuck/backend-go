package api

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/passtuck/backend-go/internal/config"
	"github.com/passtuck/backend-go/internal/security"
)

func mustBox(t *testing.T, key []byte) *security.SecretBox {
	t.Helper()
	box, err := security.NewSecretBox(key)
	if err != nil {
		t.Fatal(err)
	}
	return box
}

var testTOTPKey = bytes.Repeat([]byte{42}, 32)

func withTOTPKey(key []byte) func(*config.Config) {
	return func(c *config.Config) { c.TOTPKey = key }
}

func storedTOTP(t *testing.T, userID string) (secret, pending *string) {
	t.Helper()
	if err := testDB.QueryRow(context.Background(), `SELECT totp_secret, totp_pending FROM users WHERE id = $1`, userID).Scan(&secret, &pending); err != nil {
		t.Fatal(err)
	}
	return
}

func resetTOTPStep(t *testing.T, userID string) {
	t.Helper()
	if _, err := testDB.Exec(context.Background(), `UPDATE users SET totp_last_step = NULL, totp_policy = 'always' WHERE id = $1`, userID); err != nil {
		t.Fatal(err)
	}
}

func TestTOTPSecretsAreEncryptedAtRest(t *testing.T) {
	e := newEnvWith(t, withTOTPKey(testTOTPKey))
	u := e.register("sealed")

	plain := e.expect(e.call("POST", "/api/2fa/setup", u.token, map[string]any{}), 200, "setup").body["secret"].(string)
	if _, pending := storedTOTP(t, u.id); pending == nil || !strings.HasPrefix(*pending, "enc1:") || strings.Contains(*pending, plain) {
		t.Fatalf("pending secret stored in plaintext: %v", pending)
	}
	e.expect(e.call("POST", "/api/2fa/enable", u.token, map[string]any{"code": totpNow(plain)}), 200, "enable")
	if secret, _ := storedTOTP(t, u.id); secret == nil || !strings.HasPrefix(*secret, "enc1:") {
		t.Fatalf("secret stored in plaintext: %v", secret)
	}

	resetTOTPStep(t, u.id)
	e.expect(e.call("POST", "/api/auth/login", "", map[string]any{"email": u.email, "authHash": u.authHash}), 401, "login without a code")
	e.expect(e.call("POST", "/api/auth/login", "", map[string]any{"email": u.email, "authHash": u.authHash, "totp": totpNow(plain)}), 200, "login with a code")

	wrong := newEnvWith(t, withTOTPKey(bytes.Repeat([]byte{7}, 32)))
	resetTOTPStep(t, u.id)
	if r := wrong.call("POST", "/api/auth/login", "", map[string]any{"email": u.email, "authHash": u.authHash, "totp": totpNow(plain)}); r.status == 200 {
		t.Fatal("signed in although the server could not decrypt the 2FA secret")
	}
	none := newEnv(t)
	if r := none.call("POST", "/api/auth/login", "", map[string]any{"email": u.email, "authHash": u.authHash}); r.status == 200 {
		t.Fatal("a server without the key skipped 2FA for a sealed secret")
	}
}

func TestLegacyTOTPSecretsKeepWorkingAndGetSealed(t *testing.T) {
	e := newEnvWith(t, withTOTPKey(testTOTPKey))
	u := e.register("legacy")
	const plain = "JBSWY3DPEHPK3PXP"
	if _, err := testDB.Exec(context.Background(), `UPDATE users SET totp_secret = $2 WHERE id = $1`, u.id, plain); err != nil {
		t.Fatal(err)
	}
	resetTOTPStep(t, u.id)
	e.expect(e.call("POST", "/api/auth/login", "", map[string]any{"email": u.email, "authHash": u.authHash, "totp": totpNow(plain)}), 200, "legacy plaintext secret")

	n, err := SealTOTPSecrets(context.Background(), testDB, mustBox(t, testTOTPKey))
	if err != nil || n < 1 {
		t.Fatalf("sealed %d secrets: %v", n, err)
	}
	if secret, _ := storedTOTP(t, u.id); secret == nil || !strings.HasPrefix(*secret, "enc1:") {
		t.Fatalf("migration left the secret in plaintext: %v", secret)
	}
	resetTOTPStep(t, u.id)
	e.expect(e.call("POST", "/api/auth/login", "", map[string]any{"email": u.email, "authHash": u.authHash, "totp": totpNow(plain)}), 200, "after migration")
}
