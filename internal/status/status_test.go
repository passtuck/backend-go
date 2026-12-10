package status

import (
	"reflect"
	"testing"
	"time"
)

func TestWorst(t *testing.T) {
	if got := Worst(); got != NoData {
		t.Fatalf("empty: %s", got)
	}
	if got := Worst(Operational, Degraded, NoData); got != Degraded {
		t.Fatalf("degraded: %s", got)
	}
	if got := Worst(Degraded, Outage, Operational); got != Outage {
		t.Fatalf("outage: %s", got)
	}
}

func TestStreakOpensOutageAfterTwoFailures(t *testing.T) {
	var s streak
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	if a := s.advance(Outage, at); a.open != "" {
		t.Fatalf("opened after one failure: %+v", a)
	}
	a := s.advance(Outage, at.Add(time.Minute))
	if a.open != Outage || !a.since.Equal(at) {
		t.Fatalf("expected outage since first failure, got %+v", a)
	}
}

func TestStreakOpensDegradedAfterFiveSlowChecks(t *testing.T) {
	var s streak
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	for i := 0; i < degradedAfter-1; i++ {
		if a := s.advance(Degraded, at.Add(time.Duration(i)*time.Minute)); a.open != "" {
			t.Fatalf("opened too early at %d: %+v", i, a)
		}
	}
	if a := s.advance(Degraded, at.Add(time.Hour)); a.open != Degraded {
		t.Fatalf("expected degraded, got %+v", a)
	}
}

func TestStreakResolvesAfterThreeGoodChecks(t *testing.T) {
	var s streak
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	s.advance(Outage, at)
	s.advance(Outage, at.Add(time.Minute))
	for i := 0; i < recoveredAfter-1; i++ {
		if a := s.advance(Operational, at.Add(time.Duration(2+i)*time.Minute)); a.resolve {
			t.Fatalf("resolved too early at %d", i)
		}
	}
	a := s.advance(Operational, at.Add(10*time.Minute))
	if !a.resolve || !a.since.Equal(at.Add(2*time.Minute)) {
		t.Fatalf("expected resolve since first good check, got %+v", a)
	}
}

func TestSummarize(t *testing.T) {
	outcomes := []probeOutcome{
		{Country: "UA", Network: "a", OK: true},
		{Country: "UA", Network: "b", OK: true},
		{Country: "PL", Network: "a", OK: true},
		{Country: "PL", Network: "b", OK: false, Reason: ReasonTimeout},
		{Country: "DE", Network: "a", OK: false, Reason: ReasonDNS},
		{Country: "DE", Network: "a", OK: false, Reason: ReasonDNS},
	}
	got := Summarize([]string{"UA", "PL", "DE", "US"}, outcomes)
	want := []CountryResult{
		{Country: "UA", State: Operational, Reason: ReasonReachable, Probes: 2, Succeeded: 2, Networks: 2},
		{Country: "PL", State: Degraded, Reason: ReasonPartial, Probes: 2, Succeeded: 1, Failed: 1, Networks: 2},
		{Country: "DE", State: Outage, Reason: ReasonDNS, Probes: 2, Failed: 2, Networks: 1},
		{Country: "US", State: NoData, Reason: ReasonNoProbes},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
}

func TestParseTargets(t *testing.T) {
	got := ParseTargets("https://passtuck.com/, app.passtuck.com", "http://localhost:8080", "https://passtuck.com")
	want := []string{"passtuck.com", "app.passtuck.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestResolveRange(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, zone)
	since := time.Date(2026, 6, 1, 0, 0, 0, 0, zone)

	end, rng := ResolveRange("", now, &since)
	if end.Format(dayLayout) != "2026-12-10" || rng.From != "2026-09-12" || rng.Next != nil || rng.Previous == nil || *rng.Previous != "2026-09-11" {
		t.Fatalf("current range: %s %+v", end, rng)
	}

	_, past := ResolveRange("2026-09-11", now, &since)
	if past.Next == nil || *past.Next != "2026-12-10" {
		t.Fatalf("past range next: %+v", past)
	}
}

func TestWithMissingCountsGapsAsFailures(t *testing.T) {
	got := WithMissing(DayCounts{OK: 100}, 120)
	if got.Failed != 20 {
		t.Fatalf("expected 20 missing failures, got %+v", got)
	}
	if got := WithMissing(DayCounts{OK: 118}, 120); got.Failed != 0 {
		t.Fatalf("small gaps must be tolerated, got %+v", got)
	}
}

func TestUptime(t *testing.T) {
	if uptime(DayCounts{}) != nil {
		t.Fatal("empty day must have no uptime")
	}
	if got := *uptime(DayCounts{OK: 9999, Failed: 1}); got != 99.99 {
		t.Fatalf("got %v", got)
	}
}
