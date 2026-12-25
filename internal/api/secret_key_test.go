package api

import (
	"sync"
	"testing"

	"github.com/passtuck/backend-go/internal/config"
)

func secretKeyBody(auth, next, id string) map[string]any {
	b := map[string]any{"authHash": auth, "newAuthHash": next, "salt": b64(16), "kdf": kdf, "protectedKey": cipher(), "secretKeyId": nil, "protectedSecretKey": nil}
	if id != "" {
		b["secretKeyId"], b["protectedSecretKey"] = id, cipher()
	}
	return b
}

func (e *env) withRecovery(u user) string {
	e.t.Helper()
	auth := b64(32)
	e.expect(e.call("PUT", "/api/me/recovery", u.token, map[string]any{"authHash": u.authHash, "recoveryAuth": auth, "recoveryKey": cipher()}), 200, "set recovery")
	return auth
}

func (e *env) secretKeyID(email string) any {
	e.t.Helper()
	return e.expect(e.call("POST", "/api/auth/prelogin", "", map[string]any{"email": email}), 200, "prelogin").body["secretKeyId"]
}

func (e *env) loginWith(email, auth string, id any) resp {
	e.t.Helper()
	b := map[string]any{"email": email, "authHash": auth}
	if id != nil {
		b["secretKeyId"] = id
	}
	return e.call("POST", "/api/auth/login", "", b)
}

func TestSecretKeyEnableAndDisable(t *testing.T) {
	e := newEnv(t)
	u := e.register("skey")
	other := e.login(u)
	next := b64(32)

	r := e.expect(e.call("PUT", "/api/me/secret-key", u.token, secretKeyBody(u.authHash, next, "ABC123")), 409, "enable without recovery key")
	if r.body["error"] != "recovery_required" {
		t.Fatalf("want recovery_required, got %s", r.raw)
	}
	e.withRecovery(u)
	e.expect(e.call("PUT", "/api/me/secret-key", u.token, secretKeyBody(b64(32), next, "ABC123")), 401, "enable with a wrong password")
	e.expect(e.call("PUT", "/api/me/secret-key", "", secretKeyBody(u.authHash, next, "ABC123")), 401, "enable without a session")
	half := secretKeyBody(u.authHash, next, "ABC123")
	half["protectedSecretKey"] = nil
	e.expect(e.call("PUT", "/api/me/secret-key", u.token, half), 400, "id without the wrapped key")
	e.expect(e.call("PUT", "/api/me/secret-key", u.token, secretKeyBody(u.authHash, next, "abc-12")), 400, "malformed id")
	if e.secretKeyID(u.email) != nil {
		t.Fatal("failed attempts must not change the account")
	}
	e.expect(e.loginWith(u.email, u.authHash, nil), 200, "old login still works after failed attempts")

	body := secretKeyBody(u.authHash, next, "ABC123")
	e.expect(e.call("PUT", "/api/me/secret-key", u.token, body), 200, "enable")
	if e.secretKeyID(u.email) != "ABC123" {
		t.Fatal("prelogin must return the key id")
	}
	e.expect(e.call("GET", "/api/me", other, nil), 200, "other sessions stay signed in")
	c := e.expect(e.call("GET", "/api/me/credentials", other, nil), 200, "credentials on another device")
	if c.body["protectedSecretKey"] != body["protectedSecretKey"] || c.body["salt"] != body["salt"] {
		t.Fatalf("another device must receive the new credentials: %s", c.raw)
	}
	if _, leaked := c.body["protectedKey"]; leaked {
		t.Fatal("the wrapped user key must need the password")
	}
	e.expect(e.call("POST", "/api/me/credentials", other, map[string]any{"authHash": u.authHash}), 401, "wrapped user key with a wrong hash")
	if k := e.expect(e.call("POST", "/api/me/credentials", other, map[string]any{"authHash": next}), 200, "wrapped user key"); k.body["protectedKey"] != body["protectedKey"] {
		t.Fatalf("another device must receive the new wrapped key: %s", k.raw)
	}
	e.expect(e.call("GET", "/api/me/credentials", "", nil), 401, "credentials without a session")
	if out := e.loginWith(u.email, next, nil); out.status != 401 || out.body["error"] != "app_outdated" {
		t.Fatalf("an old app must be told to update, got %s", out.raw)
	}
	e.expect(e.loginWith(u.email, u.authHash, "ABC123"), 401, "password without the secret key")
	e.expect(e.loginWith(u.email, next, "ABC123"), 200, "login with the secret key")

	e.expect(e.call("PUT", "/api/me/secret-key", u.token, secretKeyBody(u.authHash, b64(32), "")), 401, "disable with the old hash")
	plain := b64(32)
	e.expect(e.call("PUT", "/api/me/secret-key", u.token, secretKeyBody(next, plain, "")), 200, "disable")
	if e.secretKeyID(u.email) != nil {
		t.Fatal("key id must be cleared")
	}
	e.expect(e.loginWith(u.email, plain, nil), 200, "login after disabling")
}

func TestSecretKeyPasswordChange(t *testing.T) {
	e := newEnv(t)
	u := e.register("skpw")
	e.withRecovery(u)
	next, last := b64(32), b64(32)
	e.expect(e.call("PUT", "/api/me/secret-key", u.token, secretKeyBody(u.authHash, next, "ABC123")), 200, "enable")
	change := map[string]any{"authHash": next, "newAuthHash": last, "salt": b64(16), "kdf": kdf, "protectedKey": cipher()}
	e.expect(e.call("POST", "/api/auth/password", u.token, change), 409, "change without naming the key")
	change["secretKeyId"] = "ZZZ999"
	e.expect(e.call("POST", "/api/auth/password", u.token, change), 409, "change with another key")
	e.expect(e.loginWith(u.email, next, "ABC123"), 200, "rejected change leaves the account intact")
	change["secretKeyId"] = "ABC123"
	e.expect(e.call("POST", "/api/auth/password", u.token, change), 200, "change")
	if e.secretKeyID(u.email) != "ABC123" {
		t.Fatal("changing the password must keep the secret key")
	}
	e.expect(e.loginWith(u.email, last, "ABC123"), 200, "login with the new password")
}

func TestSecretKeyRecovery(t *testing.T) {
	complete := func(u user, auth, next string) map[string]any {
		return map[string]any{"email": u.email, "recoveryAuth": auth, "salt": b64(16), "kdf": kdf, "authHash": next,
			"protectedKey": cipher(), "newRecoveryAuth": b64(32), "newRecoveryKey": cipher()}
	}
	t.Run("a new app keeps the secret key", func(t *testing.T) {
		e := newEnv(t)
		u := e.register("skrec")
		auth := e.withRecovery(u)
		body := secretKeyBody(u.authHash, b64(32), "ABC123")
		e.expect(e.call("PUT", "/api/me/secret-key", u.token, body), 200, "enable")
		e.expect(e.call("POST", "/api/auth/recover/start", "", map[string]any{"email": u.email, "recoveryAuth": b64(32)}), 401, "wrong recovery key")
		s := e.expect(e.call("POST", "/api/auth/recover/start", "", map[string]any{"email": u.email, "recoveryAuth": auth}), 200, "start")
		if s.body["protectedSecretKey"] != body["protectedSecretKey"] || s.body["secretKeyId"] != "ABC123" {
			t.Fatalf("recovery must return the wrapped secret key: %s", s.raw)
		}
		next := b64(32)
		c := complete(u, auth, next)
		c["secretKeyId"] = "ZZZ999"
		e.expect(e.call("POST", "/api/auth/recover/complete", "", c), 409, "foreign key id")
		c["secretKeyId"] = "ABC123"
		e.expect(e.call("POST", "/api/auth/recover/complete", "", c), 200, "complete")
		e.expect(e.loginWith(u.email, next, "ABC123"), 200, "login after recovery")
	})
	t.Run("an old app switches the secret key off", func(t *testing.T) {
		e := newEnv(t)
		u := e.register("skold")
		auth := e.withRecovery(u)
		e.expect(e.call("PUT", "/api/me/secret-key", u.token, secretKeyBody(u.authHash, b64(32), "ABC123")), 200, "enable")
		next := b64(32)
		e.expect(e.call("POST", "/api/auth/recover/complete", "", complete(u, auth, next)), 200, "complete")
		if e.secretKeyID(u.email) != nil {
			t.Fatal("the account would ask for a key that no longer fits")
		}
		e.expect(e.loginWith(u.email, next, nil), 200, "login after recovery")
	})
}

func TestSecretKeySwitchedOff(t *testing.T) {
	on := newEnv(t)
	u := on.register("skoff")
	on.withRecovery(u)
	next := b64(32)
	on.expect(on.call("PUT", "/api/me/secret-key", u.token, secretKeyBody(u.authHash, next, "ABC123")), 200, "enable")

	off := newEnvWith(t, func(c *config.Config) { c.SecretKeyOff = true })
	fresh := off.register("skoff2")
	off.withRecovery(fresh)
	off.expect(off.call("PUT", "/api/me/secret-key", fresh.token, secretKeyBody(fresh.authHash, b64(32), "ABC123")), 403, "enable while switched off")
	if off.expect(off.call("GET", "/api/me", fresh.token, nil), 200, "me").body["secretKeyOffered"] != false {
		t.Fatal("the feature must be hidden")
	}
	l := off.expect(off.loginWith(u.email, next, "ABC123"), 200, "existing users still sign in")
	plain := b64(32)
	off.expect(off.call("PUT", "/api/me/secret-key", l.body["token"].(string), secretKeyBody(next, plain, "")), 200, "and can switch it off")
	off.expect(off.loginWith(u.email, plain, nil), 200, "login after disabling")
}

func TestSecretKeyRequestShape(t *testing.T) {
	e := newEnv(t)
	u := e.register("skshape")
	e.withRecovery(u)
	bare := secretKeyBody(u.authHash, b64(32), "")
	e.expect(e.call("PUT", "/api/me/secret-key", u.token, bare), 409, "disable when it is not enabled")
	delete(bare, "secretKeyId")
	delete(bare, "protectedSecretKey")
	e.expect(e.call("PUT", "/api/me/secret-key", u.token, bare), 400, "fields left out")
	e.expect(e.loginWith(u.email, u.authHash, nil), 200, "the password is unchanged")
}

func TestPasswordGuessingInsideSession(t *testing.T) {
	e := newEnv(t)
	u := e.register("skguess")
	stolen := e.login(u)
	last := 0
	for i := 0; i < maxLoginFails+1; i++ {
		last = e.call("POST", "/api/me/credentials", stolen, map[string]any{"authHash": b64(32)}).status
	}
	if last != 429 {
		t.Fatalf("guessing must stop, got %d", last)
	}
	e.expect(e.call("PUT", "/api/me/recovery", stolen, map[string]any{"authHash": u.authHash, "recoveryAuth": b64(32), "recoveryKey": cipher()}), 429, "the limit is shared by password checks")
	e.expect(e.call("PUT", "/api/me/recovery", u.token, map[string]any{"authHash": u.authHash, "recoveryAuth": b64(32), "recoveryKey": cipher()}), 200, "the owner is not locked out")
}

func TestSecretKeyRace(t *testing.T) {
	e := newEnv(t)
	u := e.register("skrace")
	e.withRecovery(u)
	ids := []string{"AAA111", "BBB222", "CCC333", "DDD444"}
	hashes, codes := make([]string, len(ids)), make([]int, len(ids))
	var wg sync.WaitGroup
	for i := range ids {
		hashes[i] = b64(32)
		body := secretKeyBody(u.authHash, hashes[i], ids[i])
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i] = e.call("PUT", "/api/me/secret-key", u.token, body).status
		}()
	}
	wg.Wait()
	won := 0
	for i, code := range codes {
		if code == 200 {
			won++
			e.expect(e.loginWith(u.email, hashes[i], ids[i]), 200, "the winner opens the account")
		}
	}
	if won != 1 {
		t.Fatalf("want one winner, got %v", codes)
	}
}

func TestSecretKeyDoesNotRevealAccounts(t *testing.T) {
	e := newEnv(t)
	with, without := 0, 0
	for i := 0; i < 64 && (with < 2 || without < 2); i++ {
		email := "nobody-" + uuid() + "@example.com"
		id := e.secretKeyID(email)
		if id != e.secretKeyID(email) {
			t.Fatal("the answer for one email must not change")
		}
		want := "invalid_credentials"
		if id == nil {
			if without++; without > 2 {
				continue
			}
		} else {
			with++
			want = "app_outdated"
			if text := id.(string); !secretKeyIDRe.MatchString(text) {
				t.Fatalf("a made-up id must look real, got %q", text)
			}
			if out := e.loginWith(email, b64(32), id); out.status != 401 || out.body["error"] != "invalid_credentials" {
				t.Fatalf("login with a made-up id: %s", out.raw)
			}
		}
		if out := e.loginWith(email, b64(32), nil); out.status != 401 || out.body["error"] != want {
			t.Fatalf("want %s, got %s", want, out.raw)
		}
	}
	if with == 0 || without == 0 {
		t.Fatalf("unknown emails must look like both kinds of accounts, got %d with a key and %d without", with, without)
	}
}
