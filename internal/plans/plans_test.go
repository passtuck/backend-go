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
	if l := For(Free, 5); l.Members != 10 || l.LogDays != 15 || l.RequestsPerMonth != 10 || l.TeamsPerUser != 1 {
		t.Fatalf("free limits: %+v", l)
	}
	if l := For(Pro, 4); l.Members != 29 || l.LogDays != 90 || l.RequestsPerMonth != 0 || l.TeamsPerUser != 5 {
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
