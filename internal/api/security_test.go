package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func totpNow(secret string) string {
	key, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimRight(secret, "=")))
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(time.Now().Unix()/30))
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[off:off+4])&0x7fffffff)%1_000_000)
}

func wrongCode(right string) string {
	if right == "000000" {
		return "111111"
	}
	return "000000"
}

func (e *env) enable2fa(u user) string {
	e.t.Helper()
	secret := e.expect(e.call("POST", "/api/2fa/setup", u.token, map[string]any{}), 200, "2fa setup").body["secret"].(string)
	e.expect(e.call("POST", "/api/2fa/enable", u.token, map[string]any{"code": totpNow(secret)}), 200, "2fa enable")
	return secret
}

func TestPinUnlockAllowsHonestRetries(t *testing.T) {
	e := newEnv(t)
	u := e.register("pin-ok")
	id := e.expect(e.call("POST", "/api/unlock-devices", u.token, map[string]any{"method": "pin", "pin": "4821"}), 200, "add pin").body["id"].(string)
	e.expect(e.call("POST", "/api/unlock-devices/"+id+"/unlock", "", map[string]any{"pin": "1111"}), 401, "first typo")
	e.expect(e.call("POST", "/api/unlock-devices/"+id+"/unlock", "", map[string]any{"pin": "2222"}), 401, "second typo")
	e.expect(e.call("POST", "/api/unlock-devices/"+id+"/unlock", "", map[string]any{"pin": "4821"}), 200, "right pin after two typos")
	e.expect(e.call("POST", "/api/unlock-devices/"+id+"/unlock", "", map[string]any{"pin": "1111"}), 401, "typo after success")
	e.expect(e.call("POST", "/api/unlock-devices/"+id+"/unlock", "", map[string]any{"pin": "4821"}), 200, "counter resets after success")
}

func TestPinUnlockSurvivesParallelGuessing(t *testing.T) {
	e := newEnv(t)
	u := e.register("pin-race")
	id := e.expect(e.call("POST", "/api/unlock-devices", u.token, map[string]any{"method": "pin", "pin": "4821"}), 200, "add pin").body["id"].(string)

	const guesses = 40
	var wg sync.WaitGroup
	var mu sync.Mutex
	codes := map[string]int{}
	for i := 0; i < guesses; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			pin := fmt.Sprintf("%04d", 5000+i)
			r := e.call("POST", "/api/unlock-devices/"+id+"/unlock", "", map[string]any{"pin": pin}, "X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i+1))
			mu.Lock()
			codes[fmt.Sprint(r.status, " ", r.body["error"])]++
			mu.Unlock()
		}(i)
	}
	wg.Wait()
	if n := codes["401 invalid_pin"]; n > maxUnlockFailures-1 {
		t.Fatalf("%d parallel guesses were checked against the pin, want at most %d: %v", n, maxUnlockFailures-1, codes)
	}
	e.expect(e.call("POST", "/api/unlock-devices/"+id+"/unlock", "", map[string]any{"pin": "4821"}, "X-Forwarded-For", "192.0.2.10"), 404, "device is revoked after the burst")
}

func TestWrongTotpCountsTowardAccountLockout(t *testing.T) {
	e := newEnv(t)
	u := e.register("totp-lock")
	secret := e.enable2fa(u)
	for i := 0; i < maxLoginFails; i++ {
		r := e.call("POST", "/api/auth/login", "", map[string]any{"email": u.email, "authHash": u.authHash, "totp": wrongCode(totpNow(secret))}, "X-Forwarded-For", fmt.Sprintf("203.0.113.%d", i+1))
		if r.status != 401 {
			t.Fatalf("wrong code %d: status %d: %s", i, r.status, r.raw)
		}
	}
	e.expect(e.call("POST", "/api/auth/login", "", map[string]any{"email": u.email, "authHash": u.authHash, "totp": totpNow(secret)}, "X-Forwarded-For", "198.51.100.9"), 429, "right code while locked")
}

func TestTotpLoginStillWorks(t *testing.T) {
	e := newEnv(t)
	u := e.register("totp-ok")
	secret := e.enable2fa(u)
	e.expect(e.call("POST", "/api/auth/login", "", map[string]any{"email": u.email, "authHash": u.authHash}, "X-Forwarded-For", "198.51.100.20"), 401, "code required")
	e.expect(e.call("POST", "/api/auth/login", "", map[string]any{"email": u.email, "authHash": u.authHash, "totp": wrongCode(totpNow(secret))}, "X-Forwarded-For", "198.51.100.20"), 401, "one typo")
	time.Sleep(time.Until(time.Unix((time.Now().Unix()/30+1)*30, 0)) + 200*time.Millisecond)
	e.expect(e.call("POST", "/api/auth/login", "", map[string]any{"email": u.email, "authHash": u.authHash, "totp": totpNow(secret)}, "X-Forwarded-For", "198.51.100.20"), 200, "right code after a typo")
}

func (e *env) presetRole(u user, preset string) string {
	e.t.Helper()
	var roles []map[string]any
	_ = json.Unmarshal(e.expect(e.call("GET", "/api/orgs/"+u.orgID+"/roles", u.token, nil), 200, "roles").raw, &roles)
	for _, role := range roles {
		if role["preset"] == preset {
			return role["id"].(string)
		}
	}
	e.t.Fatalf("no %s role", preset)
	return ""
}

func TestRolesCannotBeUsedToEscalate(t *testing.T) {
	e := newEnv(t)
	owner := e.register("esc-owner")
	lead := e.register("esc-lead")
	peer := e.register("esc-peer")
	helper := e.expect(e.call("POST", "/api/orgs/"+owner.orgID+"/roles", owner.token, map[string]any{"name": "Helper", "perms": []string{"members.add", "members.assign", "roles.manage"}}), 201, "owner creates helper role").body["id"].(string)
	e.expect(e.addMember(owner, helper, lead), 200, "add lead")
	e.expect(e.addMember(owner, e.presetRole(owner, "member"), peer), 200, "add peer")
	manager := e.presetRole(owner, "manager")
	member := e.presetRole(owner, "member")
	org := "/api/orgs/" + owner.orgID

	e.expect(e.call("PATCH", org+"/members/"+lead.id, lead.token, map[string]any{"roleId": manager}), 403, "lead promotes self")
	e.expect(e.call("PATCH", org+"/members/"+peer.id, lead.token, map[string]any{"roleId": manager}), 403, "lead grants manager")
	e.expect(e.call("PATCH", org+"/members/"+peer.id, lead.token, map[string]any{"roleId": member}), 200, "lead assigns an equal role")
	e.expect(e.call("PUT", org+"/roles/"+helper, lead.token, map[string]any{"perms": []string{"members.add", "members.assign", "roles.manage", "access.manage"}}), 403, "lead edits own role")
	e.expect(e.call("POST", org+"/roles", lead.token, map[string]any{"name": "Boss", "perms": []string{"changes.approve"}}), 403, "lead creates a stronger role")
	e.expect(e.call("PUT", org+"/roles/"+manager, lead.token, map[string]any{"perms": []string{}}), 403, "lead edits a stronger role")
	e.expect(e.call("POST", org+"/roles", lead.token, map[string]any{"name": "Junior", "perms": []string{"members.add"}}), 201, "lead creates a weaker role")
	e.expect(e.call("PATCH", org+"/members/"+lead.id, owner.token, map[string]any{"roleId": manager}), 200, "owner still assigns any role")
}

func TestExtensionSessionsCannotMintAndExpireWhenIdle(t *testing.T) {
	e := newEnv(t)
	u := e.register("ext-idle")
	ext := e.expect(e.call("POST", "/api/sessions/extension", u.token, map[string]any{}), 200, "extension session").body["token"].(string)
	e.expect(e.call("POST", "/api/sessions/extension", ext, map[string]any{}), 403, "extension mints another extension session")
	if _, err := testDB.Exec(context.Background(), `UPDATE sessions SET last_seen_at = now() - interval '20 days' WHERE user_id = $1 AND kind = 'extension'`, u.id); err != nil {
		t.Fatal(err)
	}
	fresh := newEnv(t)
	fresh.expect(fresh.call("GET", "/api/me", ext, nil), 200, "extension idle for 20 days still works")
	if _, err := testDB.Exec(context.Background(), `UPDATE sessions SET last_seen_at = now() - interval '31 days' WHERE user_id = $1 AND kind = 'extension'`, u.id); err != nil {
		t.Fatal(err)
	}
	fresh = newEnv(t)
	fresh.expect(fresh.call("GET", "/api/me", ext, nil), 401, "extension idle for a month")
}
