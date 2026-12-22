package api

import "testing"

func TestSignupPages(t *testing.T) {
	e := newEnv(t)
	signup := func(from any) {
		t.Helper()
		name := "page-" + uuid()[:8]
		body := map[string]any{
			"userId": uuid(), "email": name + "@example.com", "salt": b64(16), "kdf": kdf, "authHash": b64(32),
			"protectedKey": cipher(), "publicKey": b64(91), "protectedPrivateKey": cipher(), "locale": "en",
			"org": map[string]any{"id": uuid(), "name": name, "orgKey": sealed()},
		}
		if from != nil {
			body["from"] = from
		}
		e.expect(e.call("POST", "/api/auth/register", "", body), 201, "register")
	}
	pages := func() map[string]float64 {
		t.Helper()
		out := map[string]float64{}
		res := e.call("GET", "/api/admin/stats", e.root(), nil)
		e.expect(res, 200, "stats")
		for _, p := range res.body["signupPages"].([]any) {
			row := p.(map[string]any)
			out[row["page"].(string)] = row["count"].(float64)
		}
		return out
	}
	before := pages()
	signup("en/generator~result")
	signup("en/generator~result")
	signup("home")
	signup(nil)
	signup("<script>alert(1)</script>")
	signup("share/someone@example.com")
	after := pages()
	for page, want := range map[string]float64{"en/generator~result": 2, "home": 1, "": 3} {
		if got := after[page] - before[page]; got != want {
			t.Fatalf("page %q: want +%v, got +%v", page, want, got)
		}
	}
	if len(after) != 3 {
		t.Fatalf("unexpected pages: %v", after)
	}
}
