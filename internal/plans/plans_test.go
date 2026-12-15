package plans

import (
	"testing"
	"time"
)

func TestEffective(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	past, future := now.Add(-time.Hour), now.Add(time.Hour)
	cases := []struct {
		plan  string
		until *time.Time
		want  string
	}{
		{Free, nil, Free},
		{Pro, nil, Pro},
		{Pro, &future, Pro},
		{Pro, &past, Free},
		{Agency, &now, Free},
		{"vip", nil, Free},
	}
	for _, c := range cases {
		if got := Effective(c.plan, c.until, now); got != c.want {
			t.Errorf("Effective(%q, %v) = %q, want %q", c.plan, c.until, got, c.want)
		}
	}
}

func TestLimits(t *testing.T) {
	if l := For(Free, 5); l.Members != 10 || l.LogDays != 15 || l.RequestsPerMonth != 10 || l.TeamsPerUser != 1 || l.TotpItems != 10 {
		t.Fatalf("free limits: %+v", l)
	}
	if l := For(Pro, 4); l.Members != 29 || l.LogDays != 365 || l.RequestsPerMonth != 0 || l.TeamsPerUser != 5 || l.TotpItems != 0 {
		t.Fatalf("pro limits: %+v", l)
	}
	if l := For(Agency, 0); l != (Limits{}) {
		t.Fatalf("agency limits: %+v", l)
	}
	now := time.Now()
	if LogSince(State{Limits: For(Agency, 0)}, now) != nil {
		t.Fatal("agency log must be unlimited")
	}
	if got := LogSince(State{Limits: For(Free, 0)}, now); got == nil || now.Sub(*got) < 14*24*time.Hour || now.Sub(*got) > 16*24*time.Hour {
		t.Fatalf("free log since: %v", got)
	}
}

func TestGiftMonths(t *testing.T) {
	c := Default
	c.Pro.Month, c.Pro.Year, c.Pro.GiftMonths = 200, 1, 3
	if err := c.Normalize(); err != nil || c.Pro.Year != 1800 {
		t.Fatalf("year not derived from gift months: %d %v", c.Pro.Year, err)
	}
	c.Pro.GiftMonths = 12
	if err := c.Normalize(); err == nil {
		t.Fatal("12 gift months accepted")
	}
	legacy := Catalog{Pro: Tier{Month: 200, Year: 2000}, Agency: Tier{Month: 700, Year: 8400}}
	legacy.inferGiftMonths()
	if legacy.Pro.GiftMonths != 2 || legacy.Agency.GiftMonths != 0 {
		t.Fatalf("legacy gift months: %d %d", legacy.Pro.GiftMonths, legacy.Agency.GiftMonths)
	}
}

func TestCatalog(t *testing.T) {
	defer current.Store(current.Load())
	c := Default
	c.Pro.Limits.Members = 30
	c.Free.Month = 99
	c.Agency.Discount = Discount{Percent: 20, Until: new(time.Time)}
	if err := c.Normalize(); err != nil {
		t.Fatal(err)
	}
	if c.Free.Month != 0 {
		t.Fatal("free must stay free")
	}
	current.Store(&c)
	if l := For(Pro, 2); l.Members != 32 {
		t.Fatalf("pro members from catalog: %+v", l)
	}
	if For(Free, 5).Members != 10 {
		t.Fatal("free ignores extra seats")
	}
	if a := c.Active(time.Now()); a.Agency.Discount.Percent != 0 {
		t.Fatal("expired discount must be hidden")
	}
	bad := Default
	bad.Pro.Discount.OfferCode = "a/b"
	if bad.Normalize() == nil {
		t.Fatal("offer code with slash accepted")
	}
}
