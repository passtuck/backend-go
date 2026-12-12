package security

import (
	"bytes"
	"testing"
)

func TestSecretBox(t *testing.T) {
	box, err := NewSecretBox(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := box.Seal("JBSWY3DPEHPK3PXP", "totp|alice")
	if err != nil || !IsSealed(sealed) || sealed == "JBSWY3DPEHPK3PXP" {
		t.Fatalf("seal: %q %v", sealed, err)
	}
	if got, err := box.Open(sealed, "totp|alice"); err != nil || got != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("open: %q %v", got, err)
	}
	if _, err := box.Open(sealed, "totp|bob"); err == nil {
		t.Fatal("opened under another user's context")
	}
	other, _ := NewSecretBox(bytes.Repeat([]byte{8}, 32))
	if _, err := other.Open(sealed, "totp|alice"); err == nil {
		t.Fatal("opened with another key")
	}
	var none *SecretBox
	if _, err := none.Open(sealed, "totp|alice"); err == nil {
		t.Fatal("opened without a key")
	}
	if got, err := box.Open("LEGACYPLAIN", "totp|alice"); err != nil || got != "LEGACYPLAIN" {
		t.Fatal("legacy plaintext must pass through")
	}
	if got, _ := none.Seal("x", "c"); got != "x" {
		t.Fatal("without a key Seal keeps plaintext")
	}
	if _, err := NewSecretBox([]byte("short")); err == nil {
		t.Fatal("short key accepted")
	}
}
