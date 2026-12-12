package api

import (
	"encoding/json"
	"strings"
	"testing"
)

type probe struct {
	method, path string
	body         any
}

type team struct {
	e                    *env
	owner                user
	open, closed         string
	openItem, closedItem string
	openSecret           string
	closedSecret         string
	client               string
	memberRole           string
	managerRole          string
}

func newTeam(t *testing.T) *team {
	t.Helper()
	e := newEnv(t)
	tm := &team{e: e, owner: e.register("owner")}
	tm.open = e.project(tm.owner)
	tm.closed = e.project(tm.owner)
	e.expect(e.call("PUT", "/api/orgs/"+tm.owner.orgID+"/restricted", tm.owner.token, map[string]any{"targetKind": "project", "targetId": tm.closed, "restricted": true}), 200, "restrict project")
	tm.openItem, tm.openSecret = e.item(tm.owner, tm.open)
	tm.closedItem, tm.closedSecret = e.item(tm.owner, tm.closed)
	tm.client = uuid()
	e.expect(e.call("POST", "/api/orgs/"+tm.owner.orgID+"/clients", tm.owner.token, map[string]any{"id": tm.client, "data": cipher()}), 201, "create client")

	var roles []map[string]any
	_ = json.Unmarshal(e.expect(e.call("GET", "/api/orgs/"+tm.owner.orgID+"/roles", tm.owner.token, nil), 200, "roles").raw, &roles)
	for _, r := range roles {
		switch r["preset"] {
		case "member":
			tm.memberRole = r["id"].(string)
		case "manager":
			tm.managerRole = r["id"].(string)
		}
	}
	if tm.memberRole == "" || tm.managerRole == "" {
		t.Fatalf("preset roles missing: %v", roles)
	}
	return tm
}

func (tm *team) join(name, roleID string) user {
	tm.e.t.Helper()
	u := tm.e.register(name)
	tm.e.expect(tm.e.addMember(tm.owner, roleID, u), 200, "add "+name)
	tm.e.expect(tm.e.call("POST", "/api/projects/"+tm.open+"/keys", tm.owner.token, map[string]any{
		"grants": []map[string]any{{"userId": u.id, "wrappedKey": sealed()}},
	}), 200, "share open project key with "+name)
	return u
}

func (tm *team) customRole(name string, perms ...string) string {
	tm.e.t.Helper()
	r := tm.e.expect(tm.e.call("POST", "/api/orgs/"+tm.owner.orgID+"/roles", tm.owner.token, map[string]any{"name": name, "perms": perms}), 201, "create role "+name)
	return r.body["id"].(string)
}

func (tm *team) mustDeny(t *testing.T, who user, probes []probe) {
	t.Helper()
	for _, p := range probes {
		r := tm.e.call(p.method, p.path, who.token, p.body)
		if r.status != 403 && r.status != 404 {
			t.Errorf("%s %s: status %d, want 403 or 404: %s", p.method, p.path, r.status, r.raw)
		}
		for _, secret := range []string{tm.openSecret, tm.closedSecret} {
			if strings.Contains(string(r.raw), secret) {
				t.Errorf("%s %s leaked an item secret", p.method, p.path)
			}
		}
	}
}

func (tm *team) teamAdminProbes(target user) []probe {
	org := "/api/orgs/" + tm.owner.orgID
	return []probe{
		{"PATCH", org, map[string]any{"name": "taken over"}},
		{"PUT", org + "/avatar", nil},
		{"DELETE", org + "/avatar", nil},
		{"POST", org + "/lookup", map[string]any{"email": target.email}},
		{"GET", org + "/invites", nil},
		{"GET", org + "/log", nil},
		{"POST", org + "/members/" + tm.owner.id + "/remove", map[string]any{}},
		{"GET", org + "/offboarding/" + tm.owner.id, nil},
		{"PATCH", org + "/members/" + target.id, map[string]any{"roleId": tm.managerRole}},
		{"PATCH", org + "/members/" + target.id, map[string]any{"owner": true}},
		{"POST", org + "/roles", map[string]any{"name": "mine", "perms": []string{"access.manage"}}},
		{"PUT", org + "/roles/" + tm.memberRole, map[string]any{"perms": []string{"access.manage"}}},
		{"DELETE", org + "/roles/" + tm.managerRole, nil},
		{"PUT", org + "/grants", map[string]any{"targetKind": "project", "targetId": tm.closed, "subjectKind": "user", "subjectId": target.id, "perms": []string{"view", "manage"}}},
		{"PUT", org + "/grants", map[string]any{"targetKind": "org", "targetId": tm.owner.orgID, "subjectKind": "role", "subjectId": tm.memberRole, "perms": []string{"manage"}}},
		{"PUT", org + "/restricted", map[string]any{"targetKind": "project", "targetId": tm.closed, "restricted": false}},
		{"POST", org + "/clients", map[string]any{"id": uuid(), "data": cipher()}},
		{"PUT", "/api/clients/" + tm.client, map[string]any{"data": cipher()}},
		{"DELETE", "/api/clients/" + tm.client, map[string]any{}},
	}
}

func (tm *team) openWriteProbes() []probe {
	return []probe{
		{"POST", "/api/projects/" + tm.open + "/items", map[string]any{"id": uuid(), "meta": cipher(), "secret": cipher()}},
		{"POST", "/api/projects/" + tm.open + "/items/bulk", map[string]any{"items": []map[string]any{{"id": uuid(), "meta": cipher(), "secret": cipher()}}}},
		{"PUT", "/api/items/" + tm.openItem, map[string]any{"meta": cipher(), "secret": cipher()}},
		{"POST", "/api/items/" + tm.openItem + "/rotation-ok", map[string]any{}},
		{"PUT", "/api/items/" + tm.openItem + "/move", map[string]any{"projectId": tm.closed, "meta": cipher(), "secret": cipher()}},
		{"DELETE", "/api/items/" + tm.openItem, map[string]any{"label": cipher()}},
		{"PUT", "/api/projects/" + tm.open, map[string]any{"data": cipher()}},
		{"DELETE", "/api/projects/" + tm.open, map[string]any{"label": cipher()}},
		{"POST", "/api/projects/" + tm.open + "/requests", map[string]any{"id": uuid(), "templates": []string{"login"}, "publicKey": b64(91), "protectedPrivateKey": cipher(), "expiresInHours": 24}},
		{"GET", "/api/projects/" + tm.open + "/requests", nil},
	}
}

func (tm *team) closedProbes(who user) []probe {
	return []probe{
		{"GET", "/api/projects/" + tm.closed + "/items", nil},
		{"GET", "/api/items/" + tm.closedItem + "/secret", nil},
		{"POST", "/api/items/" + tm.closedItem + "/events", map[string]any{"action": "copy", "field": "password"}},
		{"PUT", "/api/items/" + tm.closedItem + "/favorite", map[string]any{"on": true}},
		{"PUT", "/api/items/" + tm.closedItem, map[string]any{"meta": cipher(), "secret": cipher()}},
		{"DELETE", "/api/items/" + tm.closedItem, map[string]any{"label": cipher()}},
		{"POST", "/api/projects/" + tm.closed + "/items", map[string]any{"id": uuid(), "meta": cipher(), "secret": cipher()}},
		{"POST", "/api/projects/" + tm.closed + "/keys", map[string]any{"grants": []map[string]any{{"userId": who.id, "wrappedKey": sealed()}}}},
		{"DELETE", "/api/projects/" + tm.closed, map[string]any{"label": cipher()}},
	}
}

func (tm *team) assertDumpHidesClosed(t *testing.T, who user) {
	t.Helper()
	r := tm.e.call("POST", "/api/orgs/"+tm.owner.orgID+"/vault-dump", who.token, map[string]any{"purpose": "export"})
	if strings.Contains(string(r.raw), tm.closedSecret) || strings.Contains(string(r.raw), tm.closedItem) {
		t.Errorf("vault dump leaked an item from a restricted project: status %d", r.status)
	}
	tree := tm.e.call("GET", "/api/orgs/"+tm.owner.orgID+"/tree", who.token, nil)
	if strings.Contains(string(tree.raw), tm.closedSecret) {
		t.Error("tree leaked a secret from a restricted project")
	}
}

func TestPlainMemberCannotEscalate(t *testing.T) {
	tm := newTeam(t)
	e := tm.e
	m := tm.join("member", tm.memberRole)
	other := tm.join("colleague", tm.memberRole)

	e.expect(e.call("GET", "/api/orgs/"+tm.owner.orgID+"/tree", m.token, nil), 200, "member sees the tree")
	e.expect(e.call("GET", "/api/projects/"+tm.open+"/items", m.token, nil), 200, "member lists an open project")
	if got := e.expect(e.call("GET", "/api/items/"+tm.openItem+"/secret", m.token, nil), 200, "member reveals in an open project").body["secret"]; got != tm.openSecret {
		t.Fatal("member got a different secret")
	}

	tm.mustDeny(t, m, tm.teamAdminProbes(other))
	tm.mustDeny(t, m, []probe{{"PATCH", "/api/orgs/" + tm.owner.orgID + "/members/" + m.id, map[string]any{"roleId": tm.managerRole}}})
	tm.mustDeny(t, m, tm.openWriteProbes())
	tm.mustDeny(t, m, tm.closedProbes(m))
	tm.assertDumpHidesClosed(t, m)

	e.expect(e.call("GET", "/api/items/"+tm.closedItem+"/secret", tm.owner.token, nil), 200, "owner keeps access")
	var role string
	if err := testDB.QueryRow(t.Context(), `SELECT role_id::text FROM org_members WHERE org_id = $1 AND user_id = $2`, tm.owner.orgID, m.id).Scan(&role); err != nil {
		t.Fatal(err)
	}
	if role != tm.memberRole {
		t.Fatal("member's role changed")
	}
}

func TestPartialAdminCannotExceedOwnRights(t *testing.T) {
	tm := newTeam(t)
	e := tm.e
	recruiter := tm.join("recruiter", tm.customRole("recruiter", "members.add", "members.assign"))
	target := tm.join("target", tm.memberRole)
	newcomer := e.register("newcomer")

	add := e.call("POST", "/api/orgs/"+tm.owner.orgID+"/members", recruiter.token, map[string]any{"userId": newcomer.id, "roleId": tm.managerRole, "orgKey": sealed()})
	if add.status < 400 {
		t.Fatalf("recruiter added a member with a role stronger than their own: %d", add.status)
	}
	e.expect(e.call("POST", "/api/orgs/"+tm.owner.orgID+"/members", recruiter.token, map[string]any{"userId": newcomer.id, "roleId": tm.memberRole, "orgKey": sealed()}), 200, "recruiter adds a plain member")

	tm.mustDeny(t, recruiter, []probe{
		{"PATCH", "/api/orgs/" + tm.owner.orgID + "/members/" + target.id, map[string]any{"roleId": tm.managerRole}},
		{"PATCH", "/api/orgs/" + tm.owner.orgID + "/members/" + recruiter.id, map[string]any{"roleId": tm.memberRole}},
		{"PATCH", "/api/orgs/" + tm.owner.orgID + "/members/" + tm.owner.id, map[string]any{"roleId": tm.memberRole}},
		{"POST", "/api/orgs/" + tm.owner.orgID + "/roles", map[string]any{"name": "x", "perms": []string{"members.add"}}},
		{"PUT", "/api/orgs/" + tm.owner.orgID + "/grants", map[string]any{"targetKind": "project", "targetId": tm.closed, "subjectKind": "user", "subjectId": recruiter.id, "perms": []string{"view"}}},
	})
	if r := e.call("PATCH", "/api/orgs/"+tm.owner.orgID+"/members/"+target.id, recruiter.token, map[string]any{"owner": true}); r.status < 400 {
		t.Fatalf("recruiter made someone an owner: %d", r.status)
	}
	tm.mustDeny(t, recruiter, tm.closedProbes(recruiter))
	tm.assertDumpHidesClosed(t, recruiter)
}

func TestProjectGrantsStayInTheirProject(t *testing.T) {
	tm := newTeam(t)
	e := tm.e
	editor := tm.join("editor", tm.memberRole)
	e.expect(e.call("PUT", "/api/orgs/"+tm.owner.orgID+"/grants", tm.owner.token, map[string]any{
		"targetKind": "project", "targetId": tm.open, "subjectKind": "user", "subjectId": editor.id, "perms": []string{"view", "edit"},
	}), 200, "grant edit on the open project")

	e.expect(e.call("PUT", "/api/items/"+tm.openItem, editor.token, map[string]any{"meta": cipher(), "secret": cipher()}), 200, "editor edits")
	tm.mustDeny(t, editor, []probe{
		{"DELETE", "/api/items/" + tm.openItem, map[string]any{"label": cipher()}},
		{"POST", "/api/projects/" + tm.open + "/items", map[string]any{"id": uuid(), "meta": cipher(), "secret": cipher()}},
		{"PUT", "/api/projects/" + tm.open, map[string]any{"data": cipher()}},
		{"PUT", "/api/orgs/" + tm.owner.orgID + "/grants", map[string]any{"targetKind": "project", "targetId": tm.open, "subjectKind": "user", "subjectId": editor.id, "perms": []string{"view", "edit", "manage"}}},
		{"PUT", "/api/orgs/" + tm.owner.orgID + "/restricted", map[string]any{"targetKind": "project", "targetId": tm.open, "restricted": true}},
	})
	tm.mustDeny(t, editor, tm.closedProbes(editor))
}

func TestApprovalCannotBeSelfGranted(t *testing.T) {
	tm := newTeam(t)
	e := tm.e
	e.expect(e.call("PATCH", "/api/orgs/"+tm.owner.orgID, tm.owner.token, map[string]any{"requireApproval": true}), 200, "require approval")
	editor := tm.join("editor", tm.memberRole)
	e.expect(e.call("PUT", "/api/orgs/"+tm.owner.orgID+"/grants", tm.owner.token, map[string]any{
		"targetKind": "project", "targetId": tm.open, "subjectKind": "user", "subjectId": editor.id, "perms": []string{"view", "edit"},
	}), 200, "grant edit")

	proposed := e.expect(e.call("PUT", "/api/items/"+tm.openItem, editor.token, map[string]any{"meta": cipher(), "secret": cipher()}), 200, "propose edit")
	changeID, _ := proposed.body["changeId"].(string)
	if proposed.body["pending"] != true || changeID == "" {
		t.Fatalf("edit by a gated member must become a pending change: %s", proposed.raw)
	}
	if got := e.expect(e.call("GET", "/api/items/"+tm.openItem+"/secret", tm.owner.token, nil), 200, "reveal").body["secret"]; got != tm.openSecret {
		t.Fatal("pending change was applied without approval")
	}
	tm.mustDeny(t, editor, []probe{{"POST", "/api/changes/" + changeID + "/approve", map[string]any{}}})
	if r := e.call("POST", "/api/changes/"+changeID+"/reject", editor.token, map[string]any{}); r.status != 403 && r.status != 404 {
		t.Errorf("editor rejected a change: %d", r.status)
	}
	other := tm.join("other", tm.memberRole)
	if r := e.call("DELETE", "/api/changes/"+changeID, other.token, nil); r.status != 403 && r.status != 404 {
		t.Errorf("another member cancelled someone else's change: %d", r.status)
	}
	e.expect(e.call("POST", "/api/changes/"+changeID+"/approve", tm.owner.token, map[string]any{}), 200, "owner approves")
}

func TestRemovedMemberLosesEverything(t *testing.T) {
	tm := newTeam(t)
	e := tm.e
	m := tm.join("leaver", tm.memberRole)
	e.expect(e.call("GET", "/api/items/"+tm.openItem+"/secret", m.token, nil), 200, "before removal")
	e.expect(e.call("POST", "/api/orgs/"+tm.owner.orgID+"/members/"+m.id+"/remove", tm.owner.token, map[string]any{}), 200, "remove member")

	tm.mustDeny(t, m, []probe{
		{"GET", "/api/orgs/" + tm.owner.orgID + "/tree", nil},
		{"GET", "/api/orgs/" + tm.owner.orgID + "/members", nil},
		{"GET", "/api/orgs/" + tm.owner.orgID + "/trash", nil},
		{"GET", "/api/orgs/" + tm.owner.orgID + "/changes", nil},
		{"GET", "/api/orgs/" + tm.owner.orgID + "/favorites", nil},
		{"POST", "/api/orgs/" + tm.owner.orgID + "/vault-dump", map[string]any{"purpose": "export"}},
		{"GET", "/api/projects/" + tm.open + "/items", nil},
		{"GET", "/api/items/" + tm.openItem + "/secret", nil},
		{"POST", "/api/items/" + tm.openItem + "/events", map[string]any{"action": "copy", "field": "password"}},
		{"PUT", "/api/items/" + tm.openItem + "/favorite", map[string]any{"on": true}},
	})
	var keys int
	if err := testDB.QueryRow(t.Context(), `SELECT count(*) FROM project_keys WHERE user_id = $1`, m.id).Scan(&keys); err != nil {
		t.Fatal(err)
	}
	if keys != 0 {
		t.Fatalf("removed member still holds %d project keys", keys)
	}
}

func TestPersonalResourcesStayPersonal(t *testing.T) {
	tm := newTeam(t)
	e := tm.e
	alice := tm.join("alice", tm.memberRole)
	bob := tm.join("bob", tm.memberRole)

	var sessions []map[string]any
	_ = json.Unmarshal(e.expect(e.call("GET", "/api/sessions", alice.token, nil), 200, "sessions").raw, &sessions)
	if len(sessions) == 0 {
		t.Fatal("no sessions")
	}
	aliceSession := sessions[0]["id"].(string)
	e.call("DELETE", "/api/sessions/"+aliceSession, bob.token, nil)
	e.expect(e.call("GET", "/api/me", alice.token, nil), 200, "alice's session survives bob's revoke")

	ext := e.expect(e.call("POST", "/api/sessions/extension", alice.token, map[string]any{}), 200, "extension").body["token"].(string)
	e.expect(e.call("PUT", "/api/sessions/current/key", ext, map[string]any{"key": b64(32)}), 200, "store key")
	e.expect(e.call("GET", "/api/sessions/current/key", bob.token, nil), 404, "bob cannot read alice's session key")
}
