package api

import (
	"context"
	"testing"
)

func TestShareOpensOnce(t *testing.T) {
	e := newEnv(t)
	c := cipher()
	created := e.expect(e.call("POST", "/api/shares", "", map[string]any{"cipher": c, "ttl": 3600}), 200, "create share")
	id := created.body["id"].(string)

	e.expect(e.call("GET", "/api/shares/"+id, "", nil), 200, "info before open")
	e.expect(e.call("GET", "/api/shares/"+id, "", nil), 200, "info does not consume")
	opened := e.expect(e.call("POST", "/api/shares/"+id+"/open", "", map[string]any{}), 200, "open share")
	if opened.body["cipher"] != c {
		t.Fatalf("cipher = %v, want %v", opened.body["cipher"], c)
	}
	e.expect(e.call("POST", "/api/shares/"+id+"/open", "", map[string]any{}), 404, "second open")
	e.expect(e.call("GET", "/api/shares/"+id, "", nil), 404, "info after open")
}

func TestShareValidationAndExpiry(t *testing.T) {
	e := newEnv(t)
	e.expect(e.call("POST", "/api/shares", "", map[string]any{"cipher": "plain text", "ttl": 3600}), 400, "not a cipher")
	e.expect(e.call("POST", "/api/shares", "", map[string]any{"cipher": cipher(), "ttl": 42}), 400, "odd ttl")
	e.expect(e.call("GET", "/api/shares/not-a-uuid", "", nil), 400, "bad id")
	e.expect(e.call("POST", "/api/shares/"+uuid()+"/open", "", map[string]any{}), 404, "unknown share")

	id := e.expect(e.call("POST", "/api/shares", "", map[string]any{"cipher": cipher(), "ttl": 86400}), 200, "create").body["id"].(string)
	ctx := context.Background()
	if _, err := testDB.Exec(ctx, `UPDATE shares SET expires_at = now() - interval '1 second' WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	e.expect(e.call("POST", "/api/shares/"+id+"/open", "", map[string]any{}), 404, "expired share")
	if err := PurgeShares(ctx, testDB); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := testDB.QueryRow(ctx, `SELECT count(*) FROM shares WHERE id = $1`, id).Scan(&left); err != nil || left != 0 {
		t.Fatalf("expired share kept: %d %v", left, err)
	}
}

func TestShareStoreIsCapped(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	if _, err := testDB.Exec(ctx, `INSERT INTO shares (cipher, expires_at) VALUES (repeat('a', $1), now() + interval '1 hour')`, shareStoreLimit); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = testDB.Exec(ctx, `DELETE FROM shares WHERE length(cipher) = $1`, shareStoreLimit) })
	e.expect(e.call("POST", "/api/shares", "", map[string]any{"cipher": cipher(), "ttl": 3600}), 429, "store full")
}
