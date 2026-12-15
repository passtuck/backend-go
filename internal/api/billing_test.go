package api

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

const testGumroadSecret = "test-gumroad-secret-0123456789abcdefghij"

func TestParseGumroadSale(t *testing.T) {
	f := url.Values{
		"sale_id": {"s1"}, "email": {"Buyer@Mail.com"}, "product_permalink": {"https://passtuck.gumroad.com/l/qgexra"},
		"price": {"12000"}, "recurrence": {"yearly"}, "variants[Tier]": {"Agency"},
		"Email вашого акаунта Passtuck (власника команди)": {" Owner@Team.ua "},
	}
	s, ok := parseGumroadSale(f, "qgexra")
	if !ok || s.Plan != "agency" || s.Recurrence != "yearly" || s.Cents != 12000 || s.TeamEmail != "owner@team.ua" {
		t.Fatalf("parsed %+v ok=%v", s, ok)
	}
	if s.OrgID != "" {
		t.Fatalf("org without url params: %q", s.OrgID)
	}
	f.Set("url_params[org]", "AAAAAAAA-0000-4000-8000-000000000001")
	if s, _ = parseGumroadSale(f, "qgexra"); s.OrgID != "aaaaaaaa-0000-4000-8000-000000000001" {
		t.Fatalf("org param not parsed: %q", s.OrgID)
	}
	f.Set("url_params[org]", "not-a-uuid")
	if s, _ = parseGumroadSale(f, "qgexra"); s.OrgID != "" {
		t.Fatalf("invalid org accepted: %q", s.OrgID)
	}
	f.Del("url_params[org]")
	if _, ok := parseGumroadSale(f, "other"); ok {
		t.Fatal("foreign product accepted")
	}
	f.Set("variants[Tier]", "Gold")
	if _, ok := parseGumroadSale(f, "qgexra"); ok {
		t.Fatal("unknown tier accepted")
	}
}

func TestExtendPlan(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	in := func(d time.Duration) *time.Time { x := now.Add(d); return &x }

	next, ok := extendPlan("free", nil, "pro", "monthly", now)
	if !ok || !next.Equal(now.Add(billingGrace).AddDate(0, 1, 0)) {
		t.Fatalf("new pro: %v %v", next, ok)
	}
	next, ok = extendPlan("pro", in(48*time.Hour), "pro", "monthly", now)
	if !ok || !next.Equal(in(48*time.Hour).AddDate(0, 1, 0)) {
		t.Fatalf("renewal must extend from current end: %v", next)
	}
	next, ok = extendPlan("pro", in(-time.Hour), "pro", "yearly", now)
	if !ok || !next.Equal(now.Add(billingGrace).AddDate(1, 0, 0)) {
		t.Fatalf("expired pro restarts from now: %v", next)
	}
	if _, ok = extendPlan("agency", nil, "pro", "monthly", now); ok {
		t.Fatal("forever agency must not be downgraded by a pro payment")
	}
	if _, ok = extendPlan("agency", in(time.Hour), "pro", "monthly", now); ok {
		t.Fatal("active agency must not be downgraded")
	}
	if next, ok = extendPlan("pro", in(time.Hour), "agency", "monthly", now); !ok || !next.Equal(now.Add(billingGrace).AddDate(0, 1, 0)) {
		t.Fatalf("upgrade to agency: %v %v", next, ok)
	}
}

func (e *env) ping(secret string, f url.Values) int {
	e.t.Helper()
	res, err := http.Post(e.url+"/api/billing/gumroad/"+secret, "application/x-www-form-urlencoded", strings.NewReader(f.Encode()))
	if err != nil {
		e.t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

func (e *env) orgPlan(u user) string {
	e.t.Helper()
	r := e.expect(e.call("GET", "/api/admin/orgs/"+u.orgID, e.root(), nil), 200, "admin org")
	until, _ := r.body["until"].(string)
	return r.body["plan"].(string) + "|" + until
}

func TestGumroadPingGrantsPlan(t *testing.T) {
	e := newEnv(t)
	owner := e.register("payer")
	sale := func(id, tier, rec, email string) url.Values {
		return url.Values{"sale_id": {id}, "email": {email}, "product_permalink": {"qgexra"}, "price": {"1200"}, "recurrence": {rec}, "variants[Tier]": {tier}}
	}
	id := uuid()[:8]

	if c := e.ping("wrong-secret-0123456789abcdefghijklmnop", sale(id+"a", "Pro", "monthly", owner.email)); c != 404 {
		t.Fatalf("wrong secret: %d", c)
	}
	if p := e.orgPlan(owner); !strings.HasPrefix(p, "free|") {
		t.Fatalf("plan changed with wrong secret: %s", p)
	}

	if c := e.ping(testGumroadSecret, sale(id+"a", "Pro", "monthly", strings.ToUpper(owner.email))); c != 200 {
		t.Fatalf("ping: %d", c)
	}
	first := e.orgPlan(owner)
	if !strings.HasPrefix(first, "pro|") {
		t.Fatalf("pro not granted: %s", first)
	}
	e.ping(testGumroadSecret, sale(id+"a", "Pro", "monthly", owner.email))
	if again := e.orgPlan(owner); again != first {
		t.Fatalf("duplicate ping changed the plan: %s -> %s", first, again)
	}
	e.ping(testGumroadSecret, sale(id+"b", "Pro", "monthly", owner.email))
	if renewed := e.orgPlan(owner); renewed <= first {
		t.Fatalf("renewal did not extend: %s -> %s", first, renewed)
	}

	refund := func(saleID string) url.Values {
		return url.Values{"sale_id": {saleID}, "email": {owner.email}, "product_permalink": {"qgexra"}, "refunded": {"true"}}
	}
	e.ping(testGumroadSecret, refund(id+"b"))
	if p := e.orgPlan(owner); p != first {
		t.Fatalf("refunding the renewal must restore the first period: %s, want %s", p, first)
	}
	e.ping(testGumroadSecret, refund(id+"a"))
	if p := e.orgPlan(owner); !strings.HasPrefix(p, "free|") {
		t.Fatalf("refunding the only paid period must return to free: %s", p)
	}
	e.ping(testGumroadSecret, refund(id+"a"))
	if p := e.orgPlan(owner); !strings.HasPrefix(p, "free|") {
		t.Fatalf("repeated refund changed the plan: %s", p)
	}
	members := e.expect(e.call("GET", "/api/orgs/"+owner.orgID+"/members", owner.token, nil), 200, "members after refund")
	if !strings.Contains(string(members.raw), owner.email) {
		t.Fatalf("owner lost membership after refund: %s", members.raw)
	}

	stranger := url.Values{"sale_id": {id + "c"}, "email": {"nobody-" + id + "@example.com"}, "product_permalink": {"qgexra"}, "recurrence": {"monthly"}, "variants[Tier]": {"Agency"}}
	e.expect(resp{status: e.ping(testGumroadSecret, stranger)}, 200, "unmatched ping")
	pays := e.expect(e.call("GET", "/api/admin/payments", e.root(), nil), 200, "payments")
	for _, want := range []string{`"saleId":"` + id + `a","status":"refunded"`, `"saleId":"` + id + `c","status":"unmatched"`} {
		if !strings.Contains(strings.ToLower(string(pays.raw)), strings.ToLower(want)) {
			t.Fatalf("payments missing %s: %s", want, pays.raw)
		}
	}
}
