package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestOfflineCopyRespectsAccess(t *testing.T) {
	tm := newTeam(t)
	e := tm.e
	m := tm.join("offline", tm.memberRole)
	path := "/api/orgs/" + tm.owner.orgID + "/offline"

	r := e.expect(e.call("POST", path, m.token, map[string]any{}), 200, "member copy")
	if !strings.Contains(string(r.raw), tm.openSecret) {
		t.Fatal("the copy misses a visible entry")
	}
	if strings.Contains(string(r.raw), tm.closedSecret) || strings.Contains(string(r.raw), tm.closedItem) {
		t.Fatal("the copy leaked an entry from a restricted folder")
	}
	later := e.expect(e.call("POST", path, m.token, map[string]any{"since": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}), 200, "unchanged")
	if strings.Contains(string(later.raw), tm.openSecret) || !strings.Contains(string(later.raw), tm.openItem) {
		t.Fatal("an unchanged entry must come without its content")
	}
	e.expect(e.call("POST", path, m.token, map[string]any{"since": "yesterday"}), 400, "bad since")

	stranger := e.register("stranger")
	e.expect(e.call("POST", path, stranger.token, map[string]any{}), 404, "stranger copy")
	e.expect(e.call("POST", path, "", map[string]any{}), 401, "anonymous copy")

	var log []map[string]any
	_ = json.Unmarshal(e.expect(e.call("GET", "/api/orgs/"+tm.owner.orgID+"/log?actions=org.offline", tm.owner.token, nil), 200, "log").raw, &log)
	if len(log) != 1 {
		t.Fatalf("offline copy logged %d times, want once a day", len(log))
	}

	e.expect(e.call("POST", "/api/orgs/"+tm.owner.orgID+"/members/"+m.id+"/remove", tm.owner.token, map[string]any{}), 200, "remove")
	e.expect(e.call("POST", path, m.token, map[string]any{}), 404, "copy after removal")
}

func TestOfflineEventsReachTheLog(t *testing.T) {
	tm := newTeam(t)
	e := tm.e
	m := tm.join("offlinelog", tm.memberRole)
	path := "/api/orgs/" + tm.owner.orgID + "/offline/events"
	at := time.Now().Add(-2 * time.Hour).UTC().Format(time.RFC3339)
	event := func(patch map[string]any) map[string]any {
		ev := map[string]any{"itemId": tm.openItem, "type": "reveal", "action": "copy", "field": "password", "at": at}
		for k, v := range patch {
			ev[k] = v
		}
		return map[string]any{"events": []any{ev}}
	}
	e.expect(e.call("POST", path, m.token, event(nil)), 200, "reveal")
	e.expect(e.call("POST", path, m.token, event(map[string]any{"type": "copy", "action": ""})), 200, "copy")
	e.expect(e.call("POST", path, m.token, event(map[string]any{"at": time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)})), 200, "future time")
	e.expect(e.call("POST", path, m.token, event(map[string]any{"itemId": uuid()})), 200, "unknown entry is skipped")
	e.expect(e.call("POST", path, m.token, event(map[string]any{"type": "delete"})), 400, "bad type")
	e.expect(e.call("POST", path, m.token, event(map[string]any{"action": "steal"})), 400, "bad action")
	e.expect(e.call("POST", path, m.token, map[string]any{"events": []any{}}), 400, "empty")
	e.expect(e.call("POST", path, e.register("outsider").token, event(nil)), 404, "outsider")

	var log []struct {
		Details map[string]any `json:"details"`
	}
	_ = json.Unmarshal(e.expect(e.call("GET", "/api/orgs/"+tm.owner.orgID+"/log?itemId="+tm.openItem+"&userId="+m.id, tm.owner.token, nil), 200, "log").raw, &log)
	if len(log) != 3 {
		t.Fatalf("got %d entries in the log, want 3", len(log))
	}
	for _, entry := range log {
		got, err := time.Parse(time.RFC3339, entry.Details["offlineAt"].(string))
		if err != nil || got.After(time.Now().Add(time.Minute)) {
			t.Fatalf("bad offline time %v", entry.Details["offlineAt"])
		}
	}
}
