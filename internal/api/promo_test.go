package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/passtuck/backend-go/internal/config"
)

var promoCodeFormat = regexp.MustCompile(`^PT-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$`)

type gumroadCall struct {
	method, path string
	form         url.Values
}

type fakeGumroad struct {
	mu    sync.Mutex
	calls []gumroadCall
	fail  bool
}

func (f *fakeGumroad) last() gumroadCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) == 0 {
		return gumroadCall{}
	}
	return f.calls[len(f.calls)-1]
}

func (f *fakeGumroad) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func mockGumroad(t *testing.T) *fakeGumroad {
	t.Helper()
	f := &fakeGumroad{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		f.calls = append(f.calls, gumroadCall{method: r.Method, path: r.URL.Path, form: r.Form})
		fail := f.fail
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if fail {
			w.WriteHeader(500)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "message": "boom"})
			return
		}
		if r.Method == http.MethodPost {
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "offer_code": map[string]any{"id": "oc-" + r.Form.Get("name")}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
	}))
	prev := gumroadAPI
	gumroadAPI = ts.URL + "/v2"
	t.Cleanup(func() {
		gumroadAPI = prev
		ts.Close()
	})
	return f
}

func promoOf(r resp) map[string]any {
	p, _ := r.body["promo"].(map[string]any)
	return p
}

func (e *env) promoSale(saleID, email, offer string, extra ...string) int {
	e.t.Helper()
	f := url.Values{"sale_id": {saleID}, "email": {email}, "product_permalink": {"qgexra"}, "price": {"1000"}, "recurrence": {"monthly"}, "variants[Tier]": {"Pro"}, "offer_code": {offer}}
	for i := 0; i+1 < len(extra); i += 2 {
		f.Set(extra[i], extra[i+1])
	}
	return e.ping(testGumroadSecret, f)
}

func (e *env) adminPromo(code string) map[string]any {
	e.t.Helper()
	r := e.expect(e.call("GET", "/api/admin/promos", e.root(), nil), 200, "admin promos")
	list, _ := r.body["promos"].([]any)
	for _, x := range list {
		if p := x.(map[string]any); p["code"] == code {
			return p
		}
	}
	return nil
}

func TestPromoPercent(t *testing.T) {
	for score, want := range map[int]int{-10: 5, 0: 5, 4: 5, 5: 6, 50: 10, 94: 14, 95: 15, 100: 15, 500: 15} {
		if got := promoPercent(score); got != want {
			t.Errorf("promoPercent(%d) = %d, want %d", score, got, want)
		}
	}
}

func TestPromoClaimWithoutGumroad(t *testing.T) {
	e := newEnv(t)
	u := e.register("story")

	if p := promoOf(e.expect(e.call("GET", "/api/promo", u.token, nil), 200, "promo before claim")); p != nil {
		t.Fatalf("unexpected promo before claim: %v", p)
	}
	e.expect(e.call("GET", "/api/promo", "", nil), 401, "promo without token")
	e.expect(e.call("POST", "/api/promo/claim", u.token, map[string]any{"story": "Bad Story!", "score": 50}), 400, "bad story slug")
	e.expect(e.call("POST", "/api/promo/claim", u.token, map[string]any{"story": "intro", "score": 101}), 400, "score out of range")

	first := e.expect(e.call("POST", "/api/promo/claim", u.token, map[string]any{"story": "intro", "score": 100}), 200, "claim")
	p := promoOf(first)
	code, _ := p["code"].(string)
	if !promoCodeFormat.MatchString(code) || p["percent"] != float64(15) || first.body["existing"] != false || p["story"] != "intro" || p["usedAt"] != nil {
		t.Fatalf("claim: %s", first.raw)
	}

	again := e.expect(e.call("POST", "/api/promo/claim", u.token, map[string]any{"story": "other-story", "score": 0}), 200, "second claim")
	if q := promoOf(again); q["code"] != code || q["percent"] != float64(15) || q["story"] != "intro" || again.body["existing"] != true {
		t.Fatalf("second claim must return the first code: %s", again.raw)
	}
	if q := promoOf(e.expect(e.call("GET", "/api/promo", u.token, nil), 200, "get promo")); q["code"] != code {
		t.Fatalf("get promo: %v", q)
	}

	low := e.register("low")
	if q := promoOf(e.expect(e.call("POST", "/api/promo/claim", low.token, map[string]any{"story": "intro", "score": 0}), 200, "low claim")); q["percent"] != float64(5) || q["code"] == code {
		t.Fatalf("low score claim: %v", q)
	}

	payer := e.register("payer")
	if c := e.promoSale("promo-"+uuid()[:8], payer.email, ""); c != 200 {
		t.Fatalf("ping: %d", c)
	}
	if p := e.orgPlan(payer); !strings.HasPrefix(p, "pro|") {
		t.Fatalf("plan not granted: %s", p)
	}
	r := e.expect(e.call("POST", "/api/promo/claim", payer.token, map[string]any{"story": "intro", "score": 80}), 409, "paid user claim")
	if r.body["error"] != "promo_not_first" && !strings.Contains(string(r.raw), "promo_not_first") {
		t.Fatalf("paid user error: %s", r.raw)
	}

	buyer := e.register("buyer")
	e.promoSale("promo-"+uuid()[:8], "Other-"+buyer.email, "")
	e.expect(e.call("POST", "/api/promo/claim", buyer.token, map[string]any{"story": "intro", "score": 80}), 200, "unrelated payment does not block")

	if p := e.adminPromo(code); p == nil || p["gumroad"] != false || p["source"] != "story" || p["email"] != u.email {
		t.Fatalf("admin view of story promo: %v", p)
	}
}

func TestPromoClaimConcurrent(t *testing.T) {
	e := newEnv(t)
	u := e.register("racer")
	codes := make(chan string, 8)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := e.call("POST", "/api/promo/claim", u.token, map[string]any{"story": "intro", "score": i * 10})
			if r.status == 200 {
				codes <- promoOf(r)["code"].(string)
			} else {
				codes <- "error " + string(r.raw)
			}
		}()
	}
	wg.Wait()
	close(codes)
	seen := map[string]bool{}
	for c := range codes {
		seen[c] = true
	}
	if len(seen) != 1 {
		t.Fatalf("concurrent claims produced %v", seen)
	}
}

func TestPromoGumroadAndAdmin(t *testing.T) {
	g := mockGumroad(t)
	e := newEnvWith(t, func(c *config.Config) {
		c.GumroadToken = "tok-123"
		c.GumroadProdID = "prod-id=="
	})
	u := e.register("story")

	g.setFail(true)
	e.expect(e.call("POST", "/api/promo/claim", u.token, map[string]any{"story": "intro", "score": 50}), 502, "gumroad failure")
	if p := promoOf(e.expect(e.call("GET", "/api/promo", u.token, nil), 200, "promo after failure")); p != nil {
		t.Fatalf("failed claim left a promo: %v", p)
	}
	g.setFail(false)

	claim := e.expect(e.call("POST", "/api/promo/claim", u.token, map[string]any{"story": "intro", "score": 50}), 200, "claim")
	code := promoOf(claim)["code"].(string)
	c := g.last()
	if c.method != "POST" || c.path != "/v2/products/prod-id==/offer_codes" || c.form.Get("access_token") != "tok-123" || c.form.Get("name") != code ||
		c.form.Get("amount_off") != "10" || c.form.Get("offer_type") != "percent" || c.form.Get("max_purchase_count") != "1" {
		t.Fatalf("gumroad create call: %+v", c)
	}
	calls := g.count()
	e.expect(e.call("POST", "/api/promo/claim", u.token, map[string]any{"story": "intro", "score": 50}), 200, "repeat claim")
	if g.count() != calls {
		t.Fatal("repeat claim must not create another offer code")
	}

	stranger := e.register("stranger")
	for _, call := range []struct{ method, path string }{{"GET", "/api/admin/promos"}, {"POST", "/api/admin/promos"}, {"DELETE", "/api/admin/promos/" + code}} {
		e.expect(e.call(call.method, call.path, stranger.token, map[string]any{"code": "HACK-1", "percent": 100, "maxUses": 1}), 403, "non-admin "+call.method)
	}
	e.expect(e.call("GET", "/api/admin/promos", "", nil), 401, "anonymous admin list")
	if g.count() != calls {
		t.Fatal("non-admin request reached gumroad")
	}

	root := e.root()
	e.expect(e.call("POST", "/api/admin/promos", root, map[string]any{"code": "x", "percent": 10, "maxUses": 1}), 400, "short code")
	e.expect(e.call("POST", "/api/admin/promos", root, map[string]any{"code": "OK-CODE", "percent": 0, "maxUses": 1}), 400, "zero percent")
	e.expect(e.call("POST", "/api/admin/promos", root, map[string]any{"code": "OK-CODE", "percent": 10, "maxUses": 0}), 400, "zero uses")

	custom := e.expect(e.call("POST", "/api/admin/promos", root, map[string]any{"code": " spring-25 ", "percent": 25, "maxUses": 2, "note": "newsletter"}), 200, "custom code")
	if custom.body["code"] != "SPRING-25" {
		t.Fatalf("custom code: %s", custom.raw)
	}
	if c := g.last(); c.form.Get("name") != "SPRING-25" || c.form.Get("amount_off") != "25" || c.form.Get("max_purchase_count") != "2" {
		t.Fatalf("gumroad custom call: %+v", c)
	}
	e.expect(e.call("POST", "/api/admin/promos", root, map[string]any{"code": "SPRING-25", "percent": 30, "maxUses": 1}), 409, "duplicate code")
	e.expect(e.call("POST", "/api/admin/promos", root, map[string]any{"code": code, "percent": 30, "maxUses": 1}), 409, "duplicate of story code")

	gen := e.expect(e.call("POST", "/api/admin/promos", root, map[string]any{"percent": 20, "maxUses": 1}), 200, "generated code")
	genCode, _ := gen.body["code"].(string)
	if !promoCodeFormat.MatchString(genCode) {
		t.Fatalf("generated code: %s", gen.raw)
	}

	g.setFail(true)
	e.expect(e.call("POST", "/api/admin/promos", root, map[string]any{"code": "FAILS-1", "percent": 10, "maxUses": 1}), 502, "admin gumroad failure")
	g.setFail(false)
	if e.adminPromo("FAILS-1") != nil {
		t.Fatal("failed admin create left a row")
	}

	list := e.expect(e.call("GET", "/api/admin/promos", root, nil), 200, "list")
	if list.body["gumroadApi"] != true {
		t.Fatalf("gumroadApi flag: %s", list.raw)
	}
	sp := e.adminPromo("SPRING-25")
	if sp == nil || sp["source"] != "root" || sp["note"] != "newsletter" || sp["maxUses"] != float64(2) || sp["uses"] != float64(0) || sp["gumroad"] != true || sp["email"] != nil || sp["createdBy"] != e.rootEmail {
		t.Fatalf("spring promo: %v", sp)
	}
	if p := e.adminPromo(genCode); p == nil || p["percent"] != float64(20) {
		t.Fatalf("generated promo: %v", p)
	}

	id := uuid()[:8]
	nobody := "nobody-" + id + "@example.com"
	e.promoSale(id+"-r", nobody, "spring-25", "is_recurring_charge", "true")
	if p := e.adminPromo("SPRING-25"); p["uses"] != float64(0) {
		t.Fatalf("recurring charge consumed a use: %v", p)
	}
	e.promoSale(id+"-a", nobody, "spring-25")
	e.promoSale(id+"-a", nobody, "spring-25")
	if p := e.adminPromo("SPRING-25"); p["uses"] != float64(1) || p["usedAt"] != nil {
		t.Fatalf("after one sale (and a duplicate ping): %v", p)
	}
	e.promoSale(id+"-t", nobody, "SPRING-25", "test", "true")
	if p := e.adminPromo("SPRING-25"); p["uses"] != float64(1) {
		t.Fatalf("test sale consumed a use: %v", p)
	}
	e.promoSale(id+"-b", nobody, "SPRING-25")
	e.promoSale(id+"-c", nobody, "SPRING-25")
	if p := e.adminPromo("SPRING-25"); p["uses"] != float64(2) || p["usedAt"] == nil {
		t.Fatalf("after exhausting: %v", p)
	}

	e.promoSale(id+"-s", u.email, strings.ToLower(code))
	if p := promoOf(e.expect(e.call("GET", "/api/promo", u.token, nil), 200, "promo after use")); p["usedAt"] == nil {
		t.Fatalf("story promo not marked used: %v", p)
	}
	if p := e.adminPromo(code); p["uses"] != float64(1) {
		t.Fatalf("story promo uses: %v", p)
	}
	if !strings.HasPrefix(e.orgPlan(u), "pro|") {
		t.Fatal("promo sale did not grant the plan")
	}

	e.expect(e.call("DELETE", "/api/admin/promos/spring-25", root, nil), 200, "delete")
	if c := g.last(); c.method != "DELETE" || c.path != "/v2/products/prod-id==/offer_codes/oc-SPRING-25" || c.form.Get("access_token") != "tok-123" {
		t.Fatalf("gumroad delete call: %+v", c)
	}
	if e.adminPromo("SPRING-25") != nil {
		t.Fatal("deleted promo still listed")
	}
	e.expect(e.call("DELETE", "/api/admin/promos/SPRING-25", root, nil), 404, "delete again")
	e.expect(e.call("DELETE", "/api/admin/promos/"+genCode, root, nil), 200, "delete generated")
}

func (f *fakeGumroad) setFail(v bool) {
	f.mu.Lock()
	f.fail = v
	f.mu.Unlock()
}

func TestPromoActivateAndDecline(t *testing.T) {
	e := newEnv(t)
	pub := e.expect(e.call("POST", "/api/admin/promos", e.root(), map[string]any{"code": "SPRING-25", "percent": 25, "maxUses": 2, "note": "", "plan": "pro"}), 200, "create public")
	if pub.body["code"] != "SPRING-25" {
		t.Fatalf("public code: %s", pub.raw)
	}
	e.expect(e.call("GET", "/api/promo/check/spring-25", "", nil), 200, "check")

	u := e.register("holder")
	e.expect(e.call("POST", "/api/promo/activate", u.token, map[string]any{"code": "NOPE-0000"}), 404, "unknown code")
	a := promoOf(e.expect(e.call("POST", "/api/promo/activate", u.token, map[string]any{"code": " spring-25 "}), 200, "activate"))
	if a == nil || a["code"] != "SPRING-25" || a["percent"] != float64(25) || a["plan"] != "pro" {
		t.Fatalf("activated: %v", a)
	}
	if p := promoOf(e.expect(e.call("GET", "/api/promo", u.token, nil), 200, "get held")); p == nil || p["code"] != "SPRING-25" {
		t.Fatalf("held promo not on account: %v", p)
	}

	other := e.register("other")
	mine := promoOf(e.expect(e.call("POST", "/api/promo/claim", other.token, map[string]any{"story": "intro", "score": 100}), 200, "story claim"))
	e.expect(e.call("POST", "/api/promo/activate", u.token, map[string]any{"code": mine["code"]}), 404, "someone else's personal code")
	e.expect(e.call("POST", "/api/promo/activate", other.token, map[string]any{"code": "SPRING-25"}), 409, "has own active code")

	e.expect(e.call("DELETE", "/api/promo", u.token, nil), 200, "decline held")
	if p := promoOf(e.expect(e.call("GET", "/api/promo", u.token, nil), 200, "after decline")); p != nil {
		t.Fatalf("held promo survived decline: %v", p)
	}
	e.expect(e.call("POST", "/api/promo/activate", u.token, map[string]any{"code": "SPRING-25"}), 200, "reactivate")

	if c := e.promoSale("hold-"+uuid()[:8], u.email, "SPRING-25"); c != 200 {
		t.Fatalf("ping: %d", c)
	}
	if p := promoOf(e.expect(e.call("GET", "/api/promo", u.token, nil), 200, "after sale")); p == nil || p["usedAt"] == nil {
		t.Fatalf("held promo not marked used: %v", p)
	}
	e.expect(e.call("DELETE", "/api/promo", u.token, nil), 404, "cannot decline used")
	e.expect(e.call("POST", "/api/promo/activate", u.token, map[string]any{"code": "SPRING-25"}), 409, "same public code twice")
}
