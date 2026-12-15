package api

import (
	"testing"
	"time"

	"github.com/passtuck/backend-go/internal/paddle"
	"github.com/passtuck/backend-go/internal/plans"
)

func TestUsdCents(t *testing.T) {
	cases := map[int]int64{230: 599, 2300: 5199, 750: 1699, 7500: 16699, 29: 99, 290: 699, 0: 0}
	for uah, want := range cases {
		if got := usdCents(uah, 45); got != want {
			t.Fatalf("usdCents(%d) = %d, want %d", uah, got, want)
		}
	}
}

func TestDesiredPrices(t *testing.T) {
	c := plans.Default
	c.UsdRate = 45
	c.Pro.Month, c.Pro.Year, c.Pro.SeatPrice = 230, 2300, 29
	got := map[string]int{}
	for _, w := range desiredPrices(c) {
		got[w.key()] = w.UAH
	}
	if got["seat:year"] != 290 || got["pro:year"] != 2300 || got["seat:month"] != 29 {
		t.Fatalf("unexpected prices: %v", got)
	}
}

func TestPriceMatches(t *testing.T) {
	w := wantPrice{Role: plans.Pro, Period: "month", UAH: 230, USD: 599}
	p := paddle.Price{
		UnitPrice:          paddle.Money{Amount: "599", CurrencyCode: "USD"},
		UnitPriceOverrides: []paddle.Override{{CountryCodes: []string{"UA"}, UnitPrice: paddle.Money{Amount: "23000", CurrencyCode: "UAH"}}},
		Quantity:           &paddle.Quantity{Minimum: 1, Maximum: 1},
	}
	if !priceMatches(p, w) {
		t.Fatal("exact price should match")
	}
	p.UnitPrice.Amount = "699"
	if priceMatches(p, w) {
		t.Fatal("changed USD price should not match")
	}
	p.UnitPrice.Amount = "599"
	p.UnitPriceOverrides[0].UnitPrice.Amount = "24000"
	if priceMatches(p, w) {
		t.Fatal("changed UAH price should not match")
	}
}

func TestGrantsAccess(t *testing.T) {
	now := time.Now()
	end := now.Add(30 * 24 * time.Hour)
	period := &paddle.Period{StartsAt: now.Add(-time.Hour), EndsAt: end}
	sub := paddle.Subscription{Status: "active", CurrentBillingPeriod: period}
	if !grantsAccess(sub, now) {
		t.Fatal("active subscription must grant access")
	}
	sub.Status = "trialing"
	if !grantsAccess(sub, now) {
		t.Fatal("trialing subscription must grant access")
	}
	sub.Status = "active"
	sub.ScheduledChange = &paddle.ScheduledChange{Action: "cancel", EffectiveAt: end}
	if !grantsAccess(sub, now) || !accessUntil(sub, now).Equal(end) {
		t.Fatal("a scheduled cancellation must keep access until it takes effect")
	}
	if grantsAccess(sub, end.Add(time.Minute)) {
		t.Fatal("access must end once the scheduled cancellation takes effect")
	}
	canceled := now.Add(-time.Minute)
	sub = paddle.Subscription{Status: "canceled", CanceledAt: &canceled, CurrentBillingPeriod: period}
	if grantsAccess(sub, now) {
		t.Fatal("canceled subscription must not grant access")
	}
	sub = paddle.Subscription{Status: "paused", CurrentBillingPeriod: period}
	if grantsAccess(sub, now) {
		t.Fatal("paused subscription must not grant access")
	}
	sub = paddle.Subscription{Status: "past_due", CurrentBillingPeriod: period}
	if !grantsAccess(sub, now) || accessUntil(sub, now).After(now.Add(billingGrace+time.Second)) {
		t.Fatal("past_due keeps access only for the grace period")
	}
}
