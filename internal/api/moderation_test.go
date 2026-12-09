package api

import (
	"encoding/json"
	"testing"
)

func TestBanAndDelete(t *testing.T) {
	e := newEnv(t)
	u := e.register("banned")
	root := e.root()
	e.expect(e.call("POST", "/api/admin/users/"+u.id+"/ban", u.token, map[string]any{"reason": "spam"}), 403, "non-admin ban")
	e.expect(e.call("POST", "/api/admin/users/"+u.id+"/ban", root, map[string]any{"message": "spam from this account"}), 200, "ban")
	e.expect(e.call("GET", "/api/me", u.token, nil), 401, "banned session revoked")
	login := map[string]any{"email": u.email, "authHash": u.authHash}
	if r := e.expect(e.call("POST", "/api/auth/login", "", login), 403, "banned login"); r.body["error"] != "banned" && r.body["code"] != "banned" {
		t.Fatalf("ban code: %s", r.raw)
	}
	if c := e.expect(e.call("GET", "/api/admin/users/"+u.id+"/support", root, nil), 200, "card").body; c["bannedAt"] == nil || c["bannedReason"] != "spam from this account" {
		t.Fatalf("ban not on card: %v", c)
	}
	e.expect(e.call("DELETE", "/api/admin/users/"+u.id+"/ban", root, nil), 200, "unban")
	e.expect(e.call("POST", "/api/auth/login", "", login), 200, "login after unban")

	owner := e.register("owner")
	peer := e.register("peer")
	e.expect(e.addMember(owner, e.memberRole(owner), peer), 200, "add peer")
	e.expect(e.call("DELETE", "/api/admin/users/"+owner.id, root, map[string]any{"confirm": owner.email, "reason": "gdpr"}), 409, "sole owner with members")
	e.expect(e.call("DELETE", "/api/admin/orgs/"+owner.orgID, root, map[string]any{"confirm": "wrong", "reason": "abuse"}), 400, "org confirm mismatch")
	e.expect(e.call("DELETE", "/api/admin/orgs/"+owner.orgID, root, map[string]any{"confirm": "owner team", "reason": "abuse"}), 200, "delete org")
	e.expect(e.call("GET", "/api/admin/orgs/"+owner.orgID, root, nil), 404, "org gone")
	e.expect(e.call("DELETE", "/api/admin/users/"+owner.id, root, map[string]any{"confirm": "x@y.dev", "reason": "gdpr"}), 400, "user confirm mismatch")
	e.expect(e.call("DELETE", "/api/admin/users/"+owner.id, root, map[string]any{"confirm": owner.email, "reason": "gdpr"}), 200, "delete user")
	e.expect(e.call("GET", "/api/admin/users/"+owner.id+"/support", root, nil), 404, "user gone")
	e.expect(e.call("GET", "/api/me", owner.token, nil), 401, "deleted token dead")
	e.expect(e.call("DELETE", "/api/admin/users/"+peer.id, root, map[string]any{"confirm": peer.email, "reason": "gdpr"}), 200, "delete peer with own team")
	e.expect(e.call("GET", "/api/admin/orgs/"+peer.orgID, root, nil), 404, "solo team removed with user")
	var found []map[string]any
	_ = json.Unmarshal(e.expect(e.call("GET", "/api/admin/users?q="+e.rootEmail, root, nil), 200, "find root").raw, &found)
	e.expect(e.call("POST", "/api/admin/users/"+found[0]["id"].(string)+"/ban", root, map[string]any{"message": "ban myself please"}), 409, "cannot ban self")
}
