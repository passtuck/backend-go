package paddle

import (
	"testing"
	"time"
)

func TestVerify(t *testing.T) {
	body := []byte(`{"event_id":"evt_1"}`)
	now := time.Unix(1_800_000_000, 0)
	h := Sign("secret", body, now)
	if err := Verify("secret", h, body, now, 5*time.Minute); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
	if Verify("other", h, body, now, 5*time.Minute) == nil {
		t.Fatal("wrong secret accepted")
	}
	if Verify("secret", h, []byte(`{"event_id":"evt_2"}`), now, 5*time.Minute) == nil {
		t.Fatal("tampered body accepted")
	}
	if Verify("secret", h, body, now.Add(6*time.Minute), 5*time.Minute) == nil {
		t.Fatal("stale signature accepted")
	}
	if Verify("secret", "", body, now, 5*time.Minute) == nil || Verify("", h, body, now, 5*time.Minute) == nil {
		t.Fatal("empty header or secret accepted")
	}
	if Verify("secret", "ts=abc;h1=00", body, now, 5*time.Minute) == nil {
		t.Fatal("garbage header accepted")
	}
}

func TestEnvFromKey(t *testing.T) {
	if !New("pdl_sdbx_apikey_x").Sandbox || New("pdl_live_apikey_x").Sandbox {
		t.Fatal("environment is taken from the key prefix")
	}
}
