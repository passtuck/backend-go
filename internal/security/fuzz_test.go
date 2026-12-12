package security

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func FuzzParseClientData(f *testing.F) {
	f.Add([]byte(`{"type":"webauthn.get","challenge":"abc","origin":"https://app.passtuck.com"}`), "webauthn.get")
	f.Add([]byte(`{"type":"webauthn.create","origin":""}`), "webauthn.create")
	f.Add([]byte(`null`), "")
	f.Fuzz(func(t *testing.T, raw []byte, wantType string) {
		origin, _, err := ParseClientData(raw, wantType)
		if err == nil && origin == "" {
			t.Fatal("accepted client data without origin")
		}
	})
}

func FuzzParsePasskeyKey(f *testing.F) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	f.Add(spki, AlgES256)
	f.Add(spki, AlgRS256)
	f.Add([]byte{0x30, 0x00}, AlgEdDSA)
	f.Fuzz(func(t *testing.T, spki []byte, alg int) {
		_ = ParsePasskeyKey(spki, alg)
	})
}

func FuzzVerifyAssertion(f *testing.F) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	const origin = "https://app.passtuck.com"
	rp := sha256.Sum256([]byte("app.passtuck.com"))

	f.Add(uint32(1), byte(0x05), []byte{}, []byte(`{"type":"webauthn.get"}`), []byte{0x30})
	f.Add(uint32(0), byte(0x01), []byte{1, 2, 3}, []byte{}, []byte{})
	f.Add(uint32(1<<31), byte(0xff), []byte("ext"), []byte("{}"), []byte("sig"))
	f.Fuzz(func(t *testing.T, counter uint32, flags byte, ext, clientData, sig []byte) {
		authData := append(append([]byte{}, rp[:]...), flags)
		authData = binary.BigEndian.AppendUint32(authData, counter)
		authData = append(authData, ext...)

		if _, err := VerifyAssertion(spki, AlgES256, origin, authData, clientData, sig); err == nil {
			t.Fatal("accepted a fuzzed signature")
		}

		cd := sha256.Sum256(clientData)
		h := sha256.Sum256(append(append([]byte{}, authData...), cd[:]...))
		good, err := ecdsa.SignASN1(rand.Reader, key, h[:])
		if err != nil {
			t.Fatal(err)
		}
		got, err := VerifyAssertion(spki, AlgES256, origin, authData, clientData, good)
		verified := flags&0x01 != 0 && flags&0x04 != 0
		if verified && (err != nil || got != counter) {
			t.Fatalf("rejected a valid assertion: counter=%d flags=%#x err=%v", counter, flags, err)
		}
		if !verified && err == nil {
			t.Fatalf("accepted an assertion without UP/UV: flags=%#x", flags)
		}
		if _, err := VerifyAssertion(spki, AlgRS256, origin, authData, clientData, good); err == nil {
			t.Fatal("accepted an assertion under the wrong algorithm")
		}
		if _, err := VerifyAssertion(spki, AlgES256, "https://evil.example", authData, clientData, good); err == nil {
			t.Fatal("accepted an assertion for another origin")
		}
	})
}

func FuzzCheckTOTP(f *testing.F) {
	f.Add("JBSWY3DPEHPK3PXP", "123456")
	f.Add("", "")
	f.Add("jbswy3dpehpk3pxp===", " 000000 ")
	f.Add("!!!!", "abcdef")
	f.Fuzz(func(t *testing.T, secret, code string) {
		var last int64
		if step, ok := CheckTOTP(secret, code, nil); ok {
			last = step
			if _, again := CheckTOTP(secret, code, &last); again {
				t.Fatal("the same code was accepted twice")
			}
		}

		key, err := base32NoPad.DecodeString(strings.ToUpper(strings.TrimRight(secret, "=")))
		if err != nil {
			return
		}
		now := CurrentStep(time.Now())
		valid := hotp(key, now)
		step, ok := CheckTOTP(secret, valid, nil)
		if !ok || step < now-1 || step > now+1 {
			t.Fatalf("rejected the current code for secret %q", secret)
		}
		if _, ok := CheckTOTP(secret, valid, &step); ok {
			t.Fatal("replayed code accepted")
		}
	})
}

func FuzzSignerVerify(f *testing.F) {
	signer := NewSigner([]byte("fuzz-signing-key-0123456789abcdef"), time.Hour)
	tok, _, _ := signer.Sign("user", "session")
	f.Add(tok, "user", "session")
	f.Add("eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4Iiwic2lkIjoieSJ9.", "x", "y")
	f.Add("", "", "")
	f.Fuzz(func(t *testing.T, raw, userID, sessionID string) {
		if c, err := signer.Verify(raw); err == nil && (c.UserID == "" || c.SessionID == "") {
			t.Fatalf("accepted token with empty claims: %q", raw)
		}

		signed, _, err := signer.Sign(userID, sessionID)
		if err != nil {
			t.Fatal(err)
		}
		c, err := signer.Verify(signed)
		if !utf8.ValidString(userID) || !utf8.ValidString(sessionID) {
			return
		}
		if userID == "" || sessionID == "" {
			if err == nil {
				t.Fatal("accepted token with empty claims")
			}
			return
		}
		if err != nil || c.UserID != userID || c.SessionID != sessionID {
			t.Fatalf("round trip failed for %q/%q: %v", userID, sessionID, err)
		}
		other := NewSigner([]byte("another-key-0123456789abcdef0000"), time.Hour)
		if _, err := other.Verify(signed); err == nil {
			t.Fatal("token accepted under a different key")
		}
	})
}
