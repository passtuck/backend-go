package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/passtuck/backend-go/internal/access"
	"github.com/passtuck/backend-go/internal/breach"
	"github.com/passtuck/backend-go/internal/config"
	"github.com/passtuck/backend-go/internal/database"
	"github.com/passtuck/backend-go/internal/events"
	"github.com/passtuck/backend-go/internal/icons"
	"github.com/passtuck/backend-go/internal/permissions"
	"github.com/passtuck/backend-go/internal/plans"
	"github.com/passtuck/backend-go/internal/security"
	"github.com/passtuck/backend-go/internal/sessions"
)

const testDBName = "passtuck_api_test"

var (
	testDB     *database.DB
	skipReason string
)

func TestMain(m *testing.M) {
	ctx := context.Background()
	admin := os.Getenv("TEST_ADMIN_DATABASE_URL")
	if admin == "" {
		admin = "postgres://passtuck:passtuck@localhost:5432/passtuck"
	}
	if err := resetDatabase(ctx, admin); err != nil {
		skipReason = fmt.Sprintf("postgres unavailable (%v); set TEST_ADMIN_DATABASE_URL", err)
		os.Exit(m.Run())
	}
	u, _ := url.Parse(admin)
	u.Path = "/" + testDBName
	db, err := database.Open(ctx, u.String())
	if err == nil {
		err = db.Migrate(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)), permissions.MigrateLegacy)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "test database:", err)
		os.Exit(1)
	}
	testDB = db
	code := m.Run()
	db.Close()
	os.Exit(code)
}

func resetDatabase(ctx context.Context, admin string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, admin)
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, "DROP DATABASE IF EXISTS "+testDBName+" WITH (FORCE)"); err != nil {
		return err
	}
	_, err = conn.Exec(ctx, "CREATE DATABASE "+testDBName)
	return err
}

type env struct {
	t         *testing.T
	url       string
	rootEmail string
	rootToken string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	return newEnvWith(t, nil)
}

func newEnvWith(t *testing.T, tune func(*config.Config)) *env {
	t.Helper()
	if skipReason != "" {
		t.Skip(skipReason)
	}
	ctx := context.Background()
	signingKey, err := testDB.Secret(ctx, "jwt")
	if err != nil {
		t.Fatal(err)
	}
	key, _ := base64.StdEncoding.DecodeString(signingKey)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	hub := events.NewHub(testDB, log)
	rootEmail := "root-" + uuid()[:8] + "@example.com"
	cfg := config.Config{AppName: "Passtuck", TrustProxy: true, TokenTTL: time.Hour, SessionIdle: 30 * time.Minute, AllowedOrigins: []string{"app://passtuck"}, RootOwners: []string{rootEmail}, GumroadSecret: testGumroadSecret, GumroadProduct: "qgexra"}
	if tune != nil {
		tune(&cfg)
	}
	server := New(Deps{
		Config:         cfg,
		DB:             testDB,
		Guard:          access.NewGuard(testDB, hub),
		Hub:            hub,
		Sessions:       sessions.New(testDB, security.NewSigner(key, cfg.TokenTTL), hub, cfg.SessionIdle),
		Icons:          icons.New(testDB, false),
		Breach:         breach.New(),
		Log:            log,
		PreloginSecret: "test",
		TOTPBox:        mustBox(t, cfg.TOTPKey),
	})
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)
	return &env{t: t, url: ts.URL, rootEmail: rootEmail}
}

type resp struct {
	status int
	body   map[string]any
	raw    []byte
}

func (e *env) call(method, path, token string, body any, headers ...string) resp {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.url+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	out := resp{status: res.StatusCode, raw: raw}
	_ = json.Unmarshal(raw, &out.body)
	return out
}

func (e *env) expect(r resp, status int, what string) resp {
	e.t.Helper()
	if r.status != status {
		e.t.Fatalf("%s: status %d, want %d: %s", what, r.status, status, r.raw)
	}
	return r
}

func uuid() string { return sessions.NewUUID() }

func b64(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

func cipher() string { return "v1." + b64(12) + "." + b64(32) }
func sealed() string { return "s1." + b64(65) + "." + b64(12) + "." + b64(48) }

var kdf = map[string]any{"alg": "argon2id", "memoryKiB": 65536, "iterations": 3, "parallelism": 1}

type user struct {
	id, email, authHash, orgID, token string
}

func (e *env) register(name string) user {
	e.t.Helper()
	return e.registerEmail(name, fmt.Sprintf("%s-%s@example.com", name, uuid()[:8]))
}

func (e *env) root() string {
	e.t.Helper()
	if e.rootToken == "" {
		e.rootToken = e.registerEmail("root", e.rootEmail).token
	}
	return e.rootToken
}

func (e *env) registerEmail(name, email string) user {
	e.t.Helper()
	u := user{id: uuid(), email: email, authHash: b64(32), orgID: uuid()}
	e.expect(e.call("POST", "/api/auth/register", "", map[string]any{
		"userId": u.id, "email": u.email, "salt": b64(16), "kdf": kdf, "authHash": u.authHash,
		"protectedKey": cipher(), "publicKey": b64(91), "protectedPrivateKey": cipher(), "locale": "en",
		"org": map[string]any{"id": u.orgID, "name": name + " team", "orgKey": sealed()},
	}), 201, "register "+name)
	u.token = e.login(u)
	return u
}

func (e *env) login(u user) string {
	e.t.Helper()
	r := e.expect(e.call("POST", "/api/auth/login", "", map[string]any{"email": u.email, "authHash": u.authHash}), 200, "login")
	return r.body["token"].(string)
}

func (e *env) project(u user) string {
	e.t.Helper()
	id := uuid()
	e.expect(e.call("POST", "/api/orgs/"+u.orgID+"/projects", u.token, map[string]any{
		"id": id, "data": cipher(), "keys": []map[string]any{{"userId": u.id, "wrappedKey": sealed()}},
	}), 201, "create project")
	return id
}

func (e *env) item(u user, projectID string) (string, string) {
	e.t.Helper()
	id, secret := uuid(), cipher()
	e.expect(e.call("POST", "/api/projects/"+projectID+"/items", u.token, map[string]any{"id": id, "meta": cipher(), "secret": secret}), 201, "create item")
	return id, secret
}

func TestAuthLifecycle(t *testing.T) {
	e := newEnv(t)
	u := e.register("alice")

	dup := e.call("POST", "/api/auth/register", "", map[string]any{
		"userId": uuid(), "email": strings.ToUpper(u.email), "salt": b64(16), "kdf": kdf, "authHash": b64(32),
		"protectedKey": cipher(), "publicKey": b64(91), "protectedPrivateKey": cipher(),
		"org": map[string]any{"id": uuid(), "name": "x", "orgKey": sealed()},
	})
	e.expect(dup, 409, "duplicate email")

	e.expect(e.call("POST", "/api/auth/login", "", map[string]any{"email": u.email, "authHash": b64(32)}), 401, "wrong password")
	e.expect(e.call("GET", "/api/me", "", nil), 401, "no token")
	e.expect(e.call("GET", "/api/me", "not-a-token", nil), 401, "garbage token")
	e.expect(e.call("GET", "/api/me", u.token, nil), 200, "me")

	e.expect(e.call("POST", "/api/auth/logout", u.token, map[string]any{}), 200, "logout")
	e.expect(e.call("GET", "/api/me", u.token, nil), 401, "token after logout")
}

func TestPreloginDoesNotRevealAccounts(t *testing.T) {
	e := newEnv(t)
	u := e.register("bob")
	known := e.expect(e.call("POST", "/api/auth/prelogin", "", map[string]any{"email": u.email}), 200, "known prelogin")
	unknown := e.expect(e.call("POST", "/api/auth/prelogin", "", map[string]any{"email": "nobody-" + uuid()[:8] + "@example.com"}), 200, "unknown prelogin")
	for _, k := range []string{"salt", "kdf"} {
		if known.body[k] == nil || unknown.body[k] == nil {
			t.Fatalf("prelogin must answer the same shape for known and unknown emails, missing %q", k)
		}
	}
}

func TestItemLifecycle(t *testing.T) {
	e := newEnv(t)
	u := e.register("carol")
	projectID := e.project(u)
	itemID, secret := e.item(u, projectID)

	list := e.expect(e.call("GET", "/api/projects/"+projectID+"/items", u.token, nil), 200, "list items")
	if !strings.Contains(string(list.raw), itemID) {
		t.Fatal("created item missing from list")
	}

	rev := e.expect(e.call("GET", "/api/items/"+itemID+"/secret?action=copy&field=password", u.token, nil), 200, "reveal")
	if rev.body["secret"] != secret {
		t.Fatal("reveal returned a different secret")
	}
	var logged int
	if err := testDB.QueryRow(context.Background(), `SELECT count(*) FROM access_log WHERE item_id = $1 AND action = 'item.reveal'`, itemID).Scan(&logged); err != nil {
		t.Fatal(err)
	}
	if logged != 1 {
		t.Fatalf("reveal must be written to the access log once, got %d", logged)
	}

	e.expect(e.call("PUT", "/api/items/"+itemID, u.token, map[string]any{"meta": cipher(), "secret": cipher(), "rotated": true}), 200, "update")
	e.expect(e.call("DELETE", "/api/items/"+itemID, u.token, map[string]any{"label": cipher()}), 200, "delete")
	after := e.expect(e.call("GET", "/api/projects/"+projectID+"/items", u.token, nil), 200, "list after delete")
	if strings.Contains(string(after.raw), itemID) {
		t.Fatal("deleted item still listed")
	}
	e.expect(e.call("POST", "/api/items/"+itemID+"/restore", u.token, map[string]any{}), 200, "restore")
}

func TestOrgIsolation(t *testing.T) {
	e := newEnv(t)
	owner := e.register("dave")
	stranger := e.register("eve")
	projectID := e.project(owner)
	itemID, _ := e.item(owner, projectID)

	denied := []struct {
		method, path string
		body         any
	}{
		{"GET", "/api/orgs/" + owner.orgID + "/tree", nil},
		{"GET", "/api/orgs/" + owner.orgID + "/members", nil},
		{"GET", "/api/orgs/" + owner.orgID + "/log", nil},
		{"GET", "/api/projects/" + projectID + "/items", nil},
		{"GET", "/api/items/" + itemID + "/secret", nil},
		{"PUT", "/api/items/" + itemID, map[string]any{"meta": cipher(), "secret": cipher()}},
		{"DELETE", "/api/items/" + itemID, map[string]any{}},
		{"POST", "/api/projects/" + projectID + "/items", map[string]any{"id": uuid(), "meta": cipher(), "secret": cipher()}},
		{"POST", "/api/orgs/" + owner.orgID + "/projects", map[string]any{"id": uuid(), "data": cipher(), "keys": []map[string]any{{"userId": stranger.id, "wrappedKey": sealed()}}}},
	}
	for _, d := range denied {
		r := e.call(d.method, d.path, stranger.token, d.body)
		if r.status < 400 || r.status == 422 {
			t.Errorf("%s %s by another org's user: status %d, want 403/404", d.method, d.path, r.status)
		}
		if strings.Contains(string(r.raw), "v1.") {
			t.Errorf("%s %s leaked ciphertext to another org's user", d.method, d.path)
		}
	}
	e.expect(e.call("GET", "/api/items/"+itemID+"/secret", owner.token, nil), 200, "owner still has access")
}

func TestExtensionSession(t *testing.T) {
	e := newEnv(t)
	u := e.register("frank")
	ext := e.expect(e.call("POST", "/api/sessions/extension", u.token, map[string]any{}), 200, "extension session")
	token, _ := ext.body["token"].(string)
	if token == "" || token == u.token || ext.body["protectedPrivateKey"] == nil {
		t.Fatalf("extension session must be a new token with the account keys: %s", ext.raw)
	}
	e.expect(e.call("POST", "/api/sessions/extension", "", map[string]any{}), 401, "extension session needs a signed-in user")

	var list []map[string]any
	_ = json.Unmarshal(e.expect(e.call("GET", "/api/sessions", u.token, nil), 200, "sessions").raw, &list)
	var extID string
	for _, s := range list {
		if s["kind"] == "extension" {
			extID, _ = s["id"].(string)
		}
	}
	if extID == "" {
		t.Fatal("extension session not listed")
	}
	e.expect(e.call("GET", "/api/me", token, nil), 200, "extension token works")
	e.expect(e.call("DELETE", "/api/sessions/"+extID, u.token, nil), 200, "revoke extension session")
	e.expect(e.call("GET", "/api/me", token, nil), 401, "revoked extension token")
}

func TestIdleSessionsEnd(t *testing.T) {
	e := newEnv(t)
	u := e.register("grace")
	if _, err := testDB.Exec(context.Background(), `UPDATE sessions SET last_seen_at = now() - interval '31 minutes' WHERE user_id = $1`, u.id); err != nil {
		t.Fatal(err)
	}
	fresh := newEnv(t)
	fresh.expect(fresh.call("GET", "/api/me", u.token, nil), 401, "idle session")
	var list []map[string]any
	other := fresh.login(u)
	_ = json.Unmarshal(fresh.expect(fresh.call("GET", "/api/sessions", other, nil), 200, "sessions").raw, &list)
	if len(list) != 1 {
		t.Fatalf("idle sessions must not be listed, got %d sessions", len(list))
	}
}

func TestPasskeyUnlockIsSingleUse(t *testing.T) {
	e := newEnv(t)
	u := e.register("heidi")
	origin := "https://vault.example.com"
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	enc := base64.RawURLEncoding.EncodeToString
	createData := []byte(`{"type":"webauthn.create","challenge":"x","origin":"` + origin + `"}`)
	passkey := map[string]any{"credentialId": enc([]byte("cred-1")), "publicKey": enc(spki), "alg": -7, "clientData": enc(createData)}

	e.expect(e.call("POST", "/api/unlock-devices", u.token, map[string]any{"method": "passkey", "passkey": passkey}, "Origin", "https://evil.example"), 400, "origin mismatch")
	device := e.expect(e.call("POST", "/api/unlock-devices", u.token, map[string]any{"method": "passkey", "passkey": passkey}, "Origin", origin), 200, "register passkey")
	id := device.body["id"].(string)

	assertion := func() map[string]any {
		ch := e.expect(e.call("POST", "/api/unlock-devices/"+id+"/challenge", "", map[string]any{}), 200, "challenge").body["challenge"].(string)
		cd := []byte(`{"type":"webauthn.get","challenge":"` + ch + `","origin":"` + origin + `"}`)
		rp := sha256.Sum256([]byte("vault.example.com"))
		auth := append(rp[:], 0x05, 0, 0, 0, 0)
		h := sha256.Sum256(cd)
		d := sha256.Sum256(append(append([]byte{}, auth...), h[:]...))
		sig, _ := ecdsa.SignASN1(rand.Reader, key, d[:])
		return map[string]any{"clientData": enc(cd), "authData": enc(auth), "signature": enc(sig)}
	}

	first := assertion()
	e.expect(e.call("POST", "/api/unlock-devices/"+id+"/unlock", "", map[string]any{"passkey": first}), 200, "passkey unlock")
	e.expect(e.call("POST", "/api/unlock-devices/"+id+"/unlock", "", map[string]any{"passkey": first}), 401, "replayed assertion")

	tampered := assertion()
	tampered["signature"] = enc([]byte("not a signature"))
	e.expect(e.call("POST", "/api/unlock-devices/"+id+"/unlock", "", map[string]any{"passkey": tampered}), 401, "bad signature")
}

func TestWrongPasswordsCannotLockOutOthers(t *testing.T) {
	e := newEnv(t)
	u := e.register("ivan")
	wrong := map[string]any{"email": u.email, "authHash": b64(32)}
	for i := 0; i < maxLoginFails; i++ {
		e.expect(e.call("POST", "/api/auth/login", "", wrong, "X-Forwarded-For", fmt.Sprintf("203.0.113.%d", i+1)), 401, "wrong password")
	}
	right := map[string]any{"email": u.email, "authHash": u.authHash}
	e.expect(e.call("POST", "/api/auth/login", "", right, "X-Forwarded-For", "198.51.100.7"), 200, "owner still logs in from their own address")
	for i := 0; i < maxLoginFails; i++ {
		e.expect(e.call("POST", "/api/auth/login", "", wrong, "X-Forwarded-For", "203.0.113.200"), 401, "wrong password from one address")
	}
	e.expect(e.call("POST", "/api/auth/login", "", right, "X-Forwarded-For", "203.0.113.200"), 429, "that address is locked for this account")
}

func TestAccountTheme(t *testing.T) {
	e := newEnv(t)
	u := e.register("kate")
	if got := e.expect(e.call("GET", "/api/me", u.token, nil), 200, "me").body["theme"]; got != nil {
		t.Fatalf("new accounts have no stored theme, got %v", got)
	}
	e.expect(e.call("PUT", "/api/me/theme", u.token, map[string]any{"theme": "neon"}), 400, "unknown theme")
	e.expect(e.call("PUT", "/api/me/theme", u.token, map[string]any{"theme": "dark"}), 200, "set theme")
	if got := e.expect(e.call("GET", "/api/me", u.token, nil), 200, "me").body["theme"]; got != "dark" {
		t.Fatalf("theme = %v, want dark", got)
	}
}

func TestSessionKeyFollowsTheSession(t *testing.T) {
	e := newEnv(t)
	u := e.register("leo")
	ext := e.expect(e.call("POST", "/api/sessions/extension", u.token, map[string]any{}), 200, "extension session").body["token"].(string)
	e.expect(e.call("GET", "/api/sessions/current/key", ext, nil), 404, "no key yet")
	e.expect(e.call("PUT", "/api/sessions/current/key", ext, map[string]any{"key": "short"}), 400, "malformed key")
	key := b64(32)
	e.expect(e.call("PUT", "/api/sessions/current/key", ext, map[string]any{"key": key}), 200, "store key")
	if got := e.expect(e.call("GET", "/api/sessions/current/key", ext, nil), 200, "read key").body["key"]; got != key {
		t.Fatalf("key = %v, want the stored one", got)
	}
	e.expect(e.call("GET", "/api/sessions/current/key", u.token, nil), 404, "another session of the same user cannot read it")
	e.expect(e.call("POST", "/api/auth/logout", ext, map[string]any{}), 200, "logout")
	e.expect(e.call("GET", "/api/sessions/current/key", ext, nil), 401, "key is gone with the session")
}

func (e *env) memberRole(u user) string {
	e.t.Helper()
	r := e.expect(e.call("GET", "/api/orgs/"+u.orgID+"/roles", u.token, nil), 200, "roles")
	var roles []map[string]any
	_ = json.Unmarshal(r.raw, &roles)
	for _, role := range roles {
		if role["preset"] == "member" {
			return role["id"].(string)
		}
	}
	e.t.Fatal("no member role")
	return ""
}

func (e *env) registerFrom(name string, n int) user {
	e.t.Helper()
	ip := fmt.Sprintf("10.9.%d.%d", n/250, n%250+1)
	u := user{id: uuid(), email: fmt.Sprintf("%s-%s@example.com", name, uuid()[:8]), authHash: b64(32), orgID: uuid()}
	e.expect(e.call("POST", "/api/auth/register", "", map[string]any{
		"userId": u.id, "email": u.email, "salt": b64(16), "kdf": kdf, "authHash": u.authHash,
		"protectedKey": cipher(), "publicKey": b64(91), "protectedPrivateKey": cipher(), "locale": "en",
		"org": map[string]any{"id": u.orgID, "name": name + " team", "orgKey": sealed()},
	}, "X-Forwarded-For", ip), 201, "register "+name)
	return u
}

func (e *env) addMember(owner user, roleID string, m user) resp {
	e.t.Helper()
	return e.call("POST", "/api/orgs/"+owner.orgID+"/members", owner.token, map[string]any{"userId": m.id, "roleId": roleID, "orgKey": sealed()})
}

func (e *env) setPlan(orgID string, body map[string]any) {
	e.t.Helper()
	e.expect(e.call("PUT", "/api/admin/orgs/"+orgID+"/plan", e.root(), body), 200, "set plan")
}

func TestPlanLimitsNeverRemoveMembers(t *testing.T) {
	e := newEnv(t)
	owner := e.register("owner")
	role := e.memberRole(owner)
	for i := 0; i < 9; i++ {
		e.expect(e.addMember(owner, role, e.registerFrom("m", i)), 200, "add within free limit")
	}
	e.expect(e.addMember(owner, role, e.registerFrom("extra", 100)), 402, "11th member on free plan")

	e.setPlan(owner.orgID, map[string]any{"plan": "pro", "until": time.Now().Add(time.Hour).Format(time.RFC3339)})
	for i := 0; i < 5; i++ {
		e.expect(e.addMember(owner, role, e.registerFrom("p", 200+i)), 200, "add on pro plan")
	}

	e.setPlan(owner.orgID, map[string]any{"plan": "pro", "until": time.Now().Add(-time.Minute).Format(time.RFC3339)})
	members := e.expect(e.call("GET", "/api/orgs/"+owner.orgID+"/members", owner.token, nil), 200, "members after downgrade")
	var list []map[string]any
	_ = json.Unmarshal(members.raw, &list)
	active := 0
	for _, m := range list {
		if m["status"] == "active" {
			active++
		}
	}
	if active != 15 {
		t.Fatalf("members after plan expired: %d active, want all 15 kept", active)
	}
	e.expect(e.addMember(owner, role, e.registerFrom("late", 300)), 402, "adding after downgrade")

	orgs := e.expect(e.call("GET", "/api/orgs", owner.token, nil), 200, "orgs")
	if !strings.Contains(string(orgs.raw), `"plan":"free"`) {
		t.Fatalf("expired plan must show as free: %s", orgs.raw)
	}
}

func TestRootAccess(t *testing.T) {
	e := newEnv(t)
	u := e.register("someone")
	e.expect(e.call("GET", "/api/admin/stats", "", nil), 401, "no session")
	e.expect(e.call("GET", "/api/admin/stats", u.token, nil), 403, "regular user")
	e.expect(e.call("GET", "/api/admin/stats", e.root(), nil), 200, "root owner")
	e.expect(e.call("PUT", "/api/admin/orgs/"+u.orgID+"/plan", e.root(), map[string]any{"plan": "vip"}), 400, "invalid plan")
	e.expect(e.call("POST", "/api/admin/access", u.token, map[string]any{"email": u.email}), 403, "non-admin cannot grant")
	e.expect(e.call("POST", "/api/admin/access", e.root(), map[string]any{"email": "nobody-" + uuid()[:8] + "@example.com"}), 404, "unregistered email")
	e.expect(e.call("POST", "/api/admin/access", e.root(), map[string]any{"email": strings.ToUpper(u.email)}), 200, "grant")
	e.expect(e.call("GET", "/api/admin/stats", u.token, nil), 200, "granted user")
	if r := e.expect(e.call("GET", "/api/admin/access", u.token, nil), 200, "access"); r.body["owner"] != false || r.body["admins"] != nil {
		t.Fatalf("granted access: %v", r.body)
	}
	e.expect(e.call("POST", "/api/admin/access", u.token, map[string]any{"email": "x@example.com"}), 403, "admin is not owner")
	e.expect(e.call("DELETE", "/api/admin/access?email="+url.QueryEscape(u.email), e.root(), nil), 200, "revoke")
	e.expect(e.call("GET", "/api/admin/stats", u.token, nil), 403, "revoked user")
}

func TestPlanCatalog(t *testing.T) {
	e := newEnv(t)
	defer e.expect(e.call("PUT", "/api/admin/plans", e.root(), plans.Default), 200, "restore catalog")
	c := plans.Default
	c.Pro.Month = 350
	c.Pro.Discount = plans.Discount{Percent: 20, Label: "Sale", OfferCode: "SALE20"}
	e.expect(e.call("PUT", "/api/admin/plans", e.root(), c), 200, "save catalog")
	pub := e.expect(e.call("GET", "/api/plans", "", nil), 200, "public catalog")
	pro := pub.body["pro"].(map[string]any)
	if pro["month"] != float64(350) || pro["discount"].(map[string]any)["offerCode"] != "SALE20" {
		t.Fatalf("public catalog: %v", pro)
	}
	c.Pro.Discount.Percent = 99
	e.expect(e.call("PUT", "/api/admin/plans", e.root(), c), 400, "discount over 95%")
}

func (e *env) createTeam(u user) resp {
	e.t.Helper()
	return e.call("POST", "/api/orgs", u.token, map[string]any{"id": uuid(), "name": "extra team", "orgKey": sealed()})
}

func TestTeamLimitCountsOwnedTeams(t *testing.T) {
	e := newEnv(t)
	owner := e.register("founder")
	e.expect(e.createTeam(owner), 402, "second own team on free")

	other := e.register("client")
	e.expect(e.addMember(other, e.memberRole(other), owner), 200, "free owner can still join another free team")

	e.setPlan(owner.orgID, map[string]any{"plan": "pro", "until": time.Now().Add(time.Hour).Format(time.RFC3339)})
	for i := 0; i < 4; i++ {
		e.expect(e.createTeam(owner), 201, "own teams on pro")
	}
	e.expect(e.createTeam(owner), 402, "sixth own team on pro")

	e.setPlan(owner.orgID, map[string]any{"plan": "agency"})
	e.expect(e.createTeam(owner), 201, "agency owner has no team limit")
}

func TestDeepHealthChecksTheDatabase(t *testing.T) {
	e := newEnv(t)
	e.expect(e.call("GET", "/api/health", "", nil), 200, "shallow health")
	r := e.expect(e.call("GET", "/api/health?deep=1", "", nil), 200, "deep health")
	if r.body["database"] != true {
		t.Fatalf("deep health must report the database: %s", r.raw)
	}
}

func TestEndingOtherSessionsTurnsOffQuickUnlockEverywhere(t *testing.T) {
	e := newEnv(t)
	u := e.register("mira")
	login := func() string {
		return e.expect(e.call("POST", "/api/auth/login", "", map[string]any{"email": u.email, "authHash": u.authHash}), 200, "login").body["token"].(string)
	}
	type device struct{ id, secret string }
	add := func(token string) device {
		b := e.expect(e.call("POST", "/api/unlock-devices", token, map[string]any{"method": "none"}), 200, "add device").body
		return device{b["id"].(string), b["secret"].(string)}
	}
	unlock := func(d device, status int, what string) string {
		token, _ := e.expect(e.call("POST", "/api/unlock-devices/"+d.id+"/unlock", "", map[string]any{"secret": d.secret}), status, what).body["token"].(string)
		return token
	}
	others := func(token string, body map[string]any) {
		e.expect(e.call("POST", "/api/sessions/revoke-others", token, body), 200, "end others")
	}

	lockedToken := login()
	locked, mine := add(lockedToken), add(u.token)
	e.expect(e.call("POST", "/api/auth/logout", lockedToken, map[string]any{}), 200, "lock the other device")
	current := unlock(mine, 200, "unlock this device")
	others(current, map[string]any{})
	unlock(locked, 404, "locked device is turned off")
	current = unlock(mine, 200, "this device stays without naming it")

	locked = add(login())
	fresh := login()
	others(fresh, map[string]any{"keepDevice": mine.id})
	unlock(locked, 404, "open device is turned off")
	unlock(mine, 200, "named device stays")

	stranger := e.register("nora")
	theirs := add(stranger.token)
	others(login(), map[string]any{})
	unlock(mine, 404, "nothing stays when nothing is named")
	unlock(theirs, 200, "another person is not touched")
}

func TestSessionLabels(t *testing.T) {
	e := newEnv(t)
	u, stranger := e.register("olha"), e.register("petro")
	sessions := func(token string) []map[string]any {
		var list []map[string]any
		if err := json.Unmarshal(e.expect(e.call("GET", "/api/sessions", token, nil), 200, "sessions").raw, &list); err != nil {
			t.Fatal(err)
		}
		return list
	}
	current := func(token string) (string, any) {
		for _, s := range sessions(token) {
			if s["current"] == true {
				return s["id"].(string), s["label"]
			}
		}
		t.Fatal("no current session")
		return "", nil
	}
	put := func(token, id, label string, status int, what string) {
		e.expect(e.call("PUT", "/api/sessions/"+id+"/label", token, map[string]any{"label": label}), status, what)
	}
	id, label := current(u.token)
	if label != nil {
		t.Fatalf("label = %v, want none", label)
	}
	put(stranger.token, id, "mine now", 404, "another person cannot label it")
	put(u.token, id, strings.Repeat("я", 41), 400, "too long")
	put(u.token, id, "a\nb", 400, "line break")
	put(u.token, id, "  "+strings.Repeat("я", 40)+" ", 200, "longest label")
	put(u.token, id, "Work laptop", 200, "label")
	if _, label := current(u.token); label != "Work laptop" {
		t.Fatalf("label = %v", label)
	}

	d := e.expect(e.call("POST", "/api/unlock-devices", u.token, map[string]any{"method": "none"}), 200, "add device").body
	unlock := func() string {
		return e.expect(e.call("POST", "/api/unlock-devices/"+d["id"].(string)+"/unlock", "", map[string]any{"secret": d["secret"]}), 200, "unlock").body["token"].(string)
	}
	again := unlock()
	id, label = current(again)
	if label != "Work laptop" {
		t.Fatalf("label after unlock = %v", label)
	}
	put(again, id, "Home", 200, "rename")
	if _, label := current(unlock()); label != "Home" {
		t.Fatalf("renamed label after unlock = %v", label)
	}
	put(again, id, "", 200, "clear")
	if _, label := current(unlock()); label != nil {
		t.Fatalf("cleared label = %v", label)
	}
}
