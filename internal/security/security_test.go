package security

import (
	"strings"
	"testing"
	"time"
)

func TestSecretHashRoundTrip(t *testing.T) {
	hash, err := HashSecret("auth-hash-value")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hash, "scrypt$16384$8$1$") {
		t.Fatalf("unexpected format: %s", hash)
	}
	if !VerifySecret("auth-hash-value", hash) {
		t.Error("correct secret rejected")
	}
	if VerifySecret("other", hash) {
		t.Error("wrong secret accepted")
	}
	if VerifySecret("auth-hash-value", "bcrypt$garbage") {
		t.Error("foreign format accepted")
	}
}

func TestSecretHashCompatibleWithNodeServer(t *testing.T) {
	const nodeHash = "scrypt$16384$8$1$BwcHBwcHBwcHBwcHBwcHBw==$iM3Fcjd7uctOorQs8LHHKC4AdW6sZwjk2g1CkvUlapE="
	if !VerifySecret("compat-check", nodeHash) {
		t.Error("hash produced by the Node.js server must verify")
	}
}

func TestTokenSignVerify(t *testing.T) {
	signer := NewSigner([]byte("0123456789abcdef0123456789abcdef"), time.Hour)
	token, exp, err := signer.Sign("user-1", "session-1")
	if err != nil {
		t.Fatal(err)
	}
	if time.Until(exp) <= 0 {
		t.Error("expiry must be in the future")
	}
	claims, err := signer.Verify(token)
	if err != nil || claims.UserID != "user-1" || claims.SessionID != "session-1" {
		t.Fatalf("verify: %+v %v", claims, err)
	}
	other := NewSigner([]byte("another-key-another-key-another-k"), time.Hour)
	if _, err := other.Verify(token); err == nil {
		t.Error("token signed with another key accepted")
	}
	expired := NewSigner([]byte("0123456789abcdef0123456789abcdef"), -time.Minute)
	old, _, _ := expired.Sign("user-1", "session-1")
	if _, err := signer.Verify(old); err == nil {
		t.Error("expired token accepted")
	}
}

func TestHOTPMatchesRFC4226(t *testing.T) {
	key := []byte("12345678901234567890")
	want := []string{"755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"}
	for i, code := range want {
		if got := hotp(key, int64(i)); got != code {
			t.Errorf("counter %d: got %s, want %s", i, got, code)
		}
	}
}

func TestCheckTOTPRejectsReplay(t *testing.T) {
	secret := NewTOTPSecret()
	key, _ := base32NoPad.DecodeString(secret)
	now := CurrentStep(time.Now())
	code := hotp(key, now)
	step, ok := CheckTOTP(secret, code, nil)
	if !ok || step != now {
		t.Fatalf("valid code rejected: %v %v", step, ok)
	}
	if _, ok := CheckTOTP(secret, code, &step); ok {
		t.Error("replayed code accepted")
	}
	if _, ok := CheckTOTP(secret, "12345", nil); ok {
		t.Error("short code accepted")
	}
}

func TestTOTPURI(t *testing.T) {
	uri := TOTPURI("max@example.com", "Passtuck", "ABCDEF")
	for _, part := range []string{"otpauth://totp/Passtuck:max@example.com?", "secret=ABCDEF", "issuer=Passtuck", "digits=6", "period=30"} {
		if !strings.Contains(uri, part) {
			t.Errorf("uri %q lacks %q", uri, part)
		}
	}
}

func TestHashToken(t *testing.T) {
	if HashToken("abc") != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Error("token hash must be hex sha256")
	}
	if len(NewToken()) != 32 {
		t.Error("token must be 24 random bytes in base64url")
	}
}
