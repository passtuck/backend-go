package security

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"testing"
)

func TestVerifyAssertion(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err := ParsePasskeyKey(spki, AlgES256); err != nil {
		t.Fatal(err)
	}
	if ParsePasskeyKey(spki, AlgRS256) == nil {
		t.Fatal("alg mismatch accepted")
	}

	rp := sha256.Sum256([]byte("vault.example.com"))
	auth := append(rp[:], 0x05, 0, 0, 0, 7)
	cd := []byte(`{"type":"webauthn.get","challenge":"abc","origin":"https://vault.example.com"}`)
	sign := func(a []byte) []byte {
		h := sha256.Sum256(cd)
		d := sha256.Sum256(append(append([]byte{}, a...), h[:]...))
		s, _ := ecdsa.SignASN1(rand.Reader, key, d[:])
		return s
	}

	origin, ch, err := ParseClientData(cd, "webauthn.get")
	if err != nil || ch != "abc" || origin != "https://vault.example.com" {
		t.Fatal("client data", err)
	}
	if n, err := VerifyAssertion(spki, AlgES256, origin, auth, cd, sign(auth)); err != nil || n != 7 {
		t.Fatal("valid assertion rejected", err, n)
	}
	if _, err := VerifyAssertion(spki, AlgES256, "https://evil.example.com", auth, cd, sign(auth)); err == nil {
		t.Fatal("wrong rpId accepted")
	}
	noUV := append(append([]byte{}, rp[:]...), 0x01, 0, 0, 0, 7)
	if _, err := VerifyAssertion(spki, AlgES256, origin, noUV, cd, sign(noUV)); err == nil {
		t.Fatal("missing UV accepted")
	}
	bad := sign(auth)
	bad[len(bad)-1] ^= 1
	if _, err := VerifyAssertion(spki, AlgES256, origin, auth, cd, bad); err == nil {
		t.Fatal("bad signature accepted")
	}
	if _, _, err := ParseClientData(cd, "webauthn.create"); err == nil {
		t.Fatal("wrong type accepted")
	}
}
