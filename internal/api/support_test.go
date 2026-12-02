package api

import (
	"encoding/json"
	"testing"
)

func TestSupportCardAndActions(t *testing.T) {
	e := newEnv(t)
	u := e.register("client")
	e.expect(e.call("POST", "/api/auth/login", "", map[string]any{"email": u.email, "authHash": b64(32)}), 401, "bad password")
	e.expect(e.call("POST", "/api/auth/login", "", map[string]any{"email": "typo-" + u.email, "authHash": b64(32)}), 401, "unknown email")

	e.expect(e.call("GET", "/api/admin/users/"+u.id+"/support", u.token, nil), 403, "non-admin")
	card := e.expect(e.call("GET", "/api/admin/users/"+u.id+"/support", e.root(), nil), 200, "support card").body
	if card["email"] != u.email || card["twofa"] != false {
		t.Fatalf("card header: %v", card)
	}
	events, _ := card["events"].([]any)
	kinds := map[string]bool{}
	for _, ev := range events {
		m := ev.(map[string]any)
		kinds[m["kind"].(string)+":"+m["result"].(string)] = true
		if m["ip"] == nil {
			t.Fatalf("event without ip: %v", m)
		}
	}
	for _, k := range []string{"register:ok", "login:ok", "login:invalid_credentials"} {
		if !kinds[k] {
			t.Fatalf("missing event %s in %v", k, kinds)
		}
	}
	if s, _ := card["sessions"].([]any); len(s) == 0 {
		t.Fatalf("no sessions: %v", card["sessions"])
	}
	if teams, _ := card["teams"].([]any); len(teams) != 1 {
		t.Fatalf("teams: %v", card["teams"])
	}

	typo := e.expect(e.call("GET", "/api/admin/events?q=typo-", e.root(), nil), 200, "unknown email lookup")
	var list []any
	_ = json.Unmarshal(typo.raw, &list)
	if len(list) != 1 {
		t.Fatalf("typo events: %s", typo.raw)
	}

	e.expect(e.call("POST", "/api/admin/users/"+u.id+"/sign-out", e.root(), nil), 200, "sign out")
	e.expect(e.call("GET", "/api/me", u.token, nil), 401, "token revoked")
	e.expect(e.call("POST", "/api/admin/users/"+u.id+"/disable-2fa", e.root(), map[string]any{"confirm": "wrong@x.dev", "reason": "lost phone"}), 400, "confirm mismatch")
	e.expect(e.call("POST", "/api/admin/users/"+u.id+"/disable-2fa", e.root(), map[string]any{"confirm": u.email, "reason": "lost phone, verified by invoice"}), 200, "disable 2fa")
	card = e.expect(e.call("GET", "/api/admin/users/"+u.id+"/support", e.root(), nil), 200, "card after").body
	found := false
	for _, ev := range card["events"].([]any) {
		m := ev.(map[string]any)
		if m["kind"] == "support.disable_2fa" {
			found = m["details"].(map[string]any)["by"] == e.rootEmail
		}
	}
	if !found {
		t.Fatalf("support action not logged: %v", card["events"])
	}
	org := e.expect(e.call("GET", "/api/admin/orgs/"+u.orgID+"/support", e.root(), nil), 200, "org support").body
	if m, _ := org["members"].([]any); len(m) != 1 {
		t.Fatalf("org members: %v", org)
	}
}
