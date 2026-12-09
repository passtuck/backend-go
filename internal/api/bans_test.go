package api

import (
	"encoding/json"
	"testing"
)

func TestBanAppealFlow(t *testing.T) {
	e := newEnv(t)
	u := e.register("appeal")
	e.project(u)
	root := e.root()
	user := "/api/admin/users/" + u.id + "/ban"

	e.expect(e.call("POST", user, root, map[string]any{"message": "short"}), 400, "letter too short")
	e.expect(e.call("POST", user, root, map[string]any{"message": "Ви розсилали спам через спільні посилання.", "allowBackup": false}), 200, "ban")
	e.expect(e.call("POST", user, root, map[string]any{"message": "Ще раз заблокувати цей акаунт."}), 409, "already banned")
	e.expect(e.call("GET", "/api/me", u.token, nil), 401, "signed out everywhere")

	login := map[string]any{"email": u.email, "authHash": u.authHash}
	r := e.expect(e.call("POST", "/api/auth/login", "", login), 403, "banned login")
	ban, _ := r.body["token"].(string)
	if r.body["error"] != "banned" || ban == "" || r.body["protectedKey"] == nil {
		t.Fatalf("banned login must carry a ban token and keys: %s", r.raw)
	}
	e.expect(e.call("POST", "/api/auth/login", "", map[string]any{"email": u.email, "authHash": b64(32)}), 401, "wrong password shows nothing")

	view := e.expect(e.call("GET", "/api/ban", ban, nil), 200, "letter").body
	if view["message"] != "Ви розсилали спам через спільні посилання." || view["status"] != "open" || view["allowBackup"] != false {
		t.Fatalf("letter: %v", view)
	}
	e.expect(e.call("GET", "/api/me", ban, nil), 403, "ban token cannot use the app")
	e.expect(e.call("GET", "/api/orgs", ban, nil), 403, "no backup without permission")
	e.expect(e.call("POST", "/api/orgs", ban, map[string]any{}), 403, "no writes")

	e.expect(e.call("POST", "/api/ban/messages", ban, map[string]any{"text": "Це помилка, я нічого не розсилав"}), 200, "appeal")
	var list []map[string]any
	_ = json.Unmarshal(e.expect(e.call("GET", "/api/admin/bans", root, nil), 200, "ban list").raw, &list)
	found := false
	for _, b := range list {
		if b["userId"] == u.id {
			found = true
			if b["unread"] != float64(1) {
				t.Fatalf("unread: %v", b)
			}
		}
	}
	if !found {
		t.Fatal("ban not listed")
	}
	thread := e.expect(e.call("GET", user, root, nil), 200, "thread").body["ban"].(map[string]any)
	if msgs := thread["messages"].([]any); len(msgs) != 1 {
		t.Fatalf("thread: %v", thread)
	}
	e.expect(e.call("POST", user+"/messages", root, map[string]any{"text": "Надішліть, будь ласка, деталі."}), 200, "support reply")
	e.expect(e.call("PATCH", user, root, map[string]any{"allowBackup": true}), 200, "allow backup")

	fresh := newEnv(t)
	var orgs []map[string]any
	_ = json.Unmarshal(fresh.expect(fresh.call("GET", "/api/orgs", ban, nil), 200, "backup: orgs").raw, &orgs)
	fresh.expect(fresh.call("GET", "/api/orgs/"+u.orgID+"/tree", ban, nil), 200, "backup: tree")
	fresh.expect(fresh.call("POST", "/api/orgs/"+u.orgID+"/vault-dump", ban, map[string]any{"purpose": "export"}), 200, "backup: dump")
	fresh.expect(fresh.call("POST", "/api/orgs/"+u.orgID+"/projects", ban, map[string]any{}), 403, "backup is read-only")
	if msgs := fresh.expect(fresh.call("GET", "/api/ban", ban, nil), 200, "thread for user").body["messages"].([]any); len(msgs) != 2 {
		t.Fatalf("user thread: %v", msgs)
	} else if _, leaked := msgs[1].(map[string]any)["author"]; leaked {
		t.Fatal("support email must not be shown to the user")
	}

	e.expect(e.call("POST", user+"/decision", root, map[string]any{"decision": "final", "note": "Рішення остаточне."}), 200, "final")
	e.expect(e.call("POST", "/api/ban/messages", ban, map[string]any{"text": "ще раз"}), 409, "closed dispute")
	if v := e.expect(e.call("GET", "/api/ban", ban, nil), 200, "final letter").body; v["status"] != "final" {
		t.Fatalf("status: %v", v)
	}
	e.expect(e.call("POST", "/api/auth/login", "", login), 403, "still banned")

	e.expect(e.call("POST", user+"/decision", root, map[string]any{"decision": "lift"}), 200, "lift")
	e.expect(newEnv(t).call("GET", "/api/ban", ban, nil), 401, "ban token dies on unban")
	e.expect(e.call("POST", "/api/auth/login", "", login), 200, "login after unban")
	e.expect(e.call("POST", user, root, map[string]any{"message": "Повторне порушення правил сервісу."}), 200, "can be banned again")
	if v := e.expect(e.call("GET", user, root, nil), 200, "new thread").body["ban"].(map[string]any); len(v["messages"].([]any)) != 0 || v["status"] != "open" {
		t.Fatalf("new ban must start clean: %v", v)
	}
}

func TestNormalUsersCannotReachBanEndpoints(t *testing.T) {
	e := newEnv(t)
	u := e.register("clean")
	e.expect(e.call("GET", "/api/ban", u.token, nil), 404, "not banned")
	e.expect(e.call("POST", "/api/ban/messages", u.token, map[string]any{"text": "hi"}), 404, "not banned")
	e.expect(e.call("GET", "/api/admin/bans", u.token, nil), 403, "admin only")
}
