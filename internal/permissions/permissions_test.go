package permissions

import (
	"slices"
	"testing"
)

func member(id string, role *string, perms ...string) Member {
	s := Set{}
	s.Add(perms...)
	return Member{UserID: id, RoleID: role, Team: s}
}

func ptr(s string) *string { return &s }

func TestProjectPerms(t *testing.T) {
	designers := ptr("role-designers")
	group := ptr("client-1")
	open := ProjectRef{ID: "p-open", ClientID: group}
	closed := ProjectRef{ID: "p-closed", ClientID: group, Restricted: true}
	grants := []Grant{
		{TargetKind: "project", TargetID: "p-open", SubjectKind: "role", SubjectID: *designers, Perms: []string{"edit"}},
		{TargetKind: "client", TargetID: *group, SubjectKind: "user", SubjectID: "u-anna", Perms: []string{"create"}},
		{TargetKind: "org", TargetID: "org", SubjectKind: "user", SubjectID: "u-ivan", Perms: []string{"delete"}},
	}

	cases := []struct {
		name string
		m    Member
		p    ProjectRef
		want []string
	}{
		{"everyone sees an open folder", member("u-new", nil), open, []string{"view"}},
		{"nobody sees a restricted folder by default", member("u-new", nil), closed, nil},
		{"role grant adds edit", member("u-bob", designers), open, []string{"view", "edit"}},
		{"group grant reaches restricted folders", member("u-anna", nil), closed, []string{"view", "create"}},
		{"team grant skips restricted folders", member("u-ivan", nil), closed, nil},
		{"team grant applies to open folders", member("u-ivan", nil), open, []string{"view", "delete"}},
		{"access managers see everything", member("u-lead", nil, "access.manage"), closed, ResPerms},
		{"owners see everything", Member{UserID: "u-own", Owner: true, Team: Set{}}, closed, ResPerms},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := ProjectPerms(c.m, grants, c.p).List()
			slices.Sort(got)
			want := slices.Clone(c.want)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("got %v, want %v", got, want)
			}
		})
	}
}

func TestClientPerms(t *testing.T) {
	c := ClientRef{ID: "client-1", Restricted: true}
	grants := []Grant{{TargetKind: "client", TargetID: "client-1", SubjectKind: "user", SubjectID: "u-anna", Perms: []string{"manage"}}}
	if ClientPerms(member("u-new", nil), grants, c).Has("view") {
		t.Error("restricted group must be hidden")
	}
	got := ClientPerms(member("u-anna", nil), grants, c)
	if !got.Has("view") || !got.Has("manage") {
		t.Errorf("granted user must see and manage the group, got %v", got.List())
	}
}

func TestValidation(t *testing.T) {
	if !ValidTeamPerms([]string{"members.add", "changes.approve"}) || ValidTeamPerms([]string{"root"}) {
		t.Error("team permission validation is wrong")
	}
	if !ValidResPerms([]string{"view", "manage"}) || ValidResPerms([]string{"view", "admin"}) {
		t.Error("resource permission validation is wrong")
	}
}

func TestMemberHelpers(t *testing.T) {
	approver := member("u", nil, "changes.approve")
	if !approver.CanApprove() || approver.FullAccess() {
		t.Error("approver flags are wrong")
	}
	owner := Member{Owner: true, Team: Set{}}
	if !owner.CanApprove() || !owner.FullAccess() {
		t.Error("owner must approve and have full access")
	}
}
