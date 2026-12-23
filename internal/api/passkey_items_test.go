package api

import (
	"testing"
)

func TestOldClientCannotDropPasskeys(t *testing.T) {
	e := newEnv(t)
	u := e.register("passkeys")
	project := e.project(u)
	id := uuid()
	const first, second = "00112233445566aa", "ffeeddccbbaa9988"
	put := func(body map[string]any) resp {
		body["meta"], body["secret"] = cipher(), cipher()
		return e.call("PUT", "/api/items/"+id, u.token, body)
	}
	e.expect(e.call("POST", "/api/projects/"+project+"/items", u.token, map[string]any{"id": id, "meta": cipher(), "secret": cipher()}), 201, "create")
	e.expect(put(map[string]any{}), 200, "plain edit")
	e.expect(put(map[string]any{"passkeyTag": first}), 200, "add passkey")
	e.expect(put(map[string]any{}), 409, "old client edit")
	e.expect(put(map[string]any{"passkeyTag": second}), 409, "stale add")
	e.expect(put(map[string]any{"passkeyTag": second, "passkeyBase": second}), 409, "wrong base")
	e.expect(put(map[string]any{"passkeyTag": "nope", "passkeyBase": first}), 400, "bad tag")
	e.expect(put(map[string]any{"passkeyTag": first, "passkeyBase": first}), 200, "edit keeping passkey")
	e.expect(put(map[string]any{"passkeyTag": second, "passkeyBase": first}), 200, "second passkey")
	e.expect(put(map[string]any{"passkeyBase": second}), 200, "remove passkeys")
	e.expect(put(map[string]any{}), 200, "plain edit again")
	e.expect(e.call("GET", "/api/items/"+id+"/secret?action=passkey", u.token, nil), 200, "sign in reveal")
}

func TestApprovedEditCannotDropPasskeys(t *testing.T) {
	tm := newTeam(t)
	e := tm.e
	e.expect(e.call("PATCH", "/api/orgs/"+tm.owner.orgID, tm.owner.token, map[string]any{"requireApproval": true}), 200, "require approval")
	editor := tm.join("editor", tm.memberRole)
	e.expect(e.call("PUT", "/api/orgs/"+tm.owner.orgID+"/grants", tm.owner.token, map[string]any{
		"targetKind": "project", "targetId": tm.open, "subjectKind": "user", "subjectId": editor.id, "perms": []string{"view", "edit"},
	}), 200, "grant edit")
	const tag = "00112233445566aa"
	edit := func(token string, body map[string]any) resp {
		body["meta"], body["secret"] = cipher(), cipher()
		return e.call("PUT", "/api/items/"+tm.openItem, token, body)
	}
	proposed := e.expect(edit(editor.token, map[string]any{}), 200, "propose")
	e.expect(edit(tm.owner.token, map[string]any{"passkeyTag": tag}), 200, "owner adds passkey")
	approve := func(r resp) resp {
		return e.call("POST", "/api/changes/"+r.body["changeId"].(string)+"/approve", tm.owner.token, map[string]any{})
	}
	e.expect(approve(proposed), 409, "stale approval")
	e.expect(e.call("DELETE", "/api/changes/"+proposed.body["changeId"].(string), editor.token, nil), 200, "cancel")
	e.expect(edit(editor.token, map[string]any{}), 409, "propose without passkey")
	kept := e.expect(edit(editor.token, map[string]any{"passkeyTag": tag, "passkeyBase": tag}), 200, "propose keeping passkey")
	e.expect(approve(kept), 200, "approve")
	e.expect(edit(tm.owner.token, map[string]any{}), 409, "tag survived approval")
}
