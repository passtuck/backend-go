package httpx

import (
	"strings"
	"testing"
)

func FuzzNormalizeEmail(f *testing.F) {
	f.Add("User@Example.com")
	f.Add("  a.b+tag@sub.example.co  ")
	f.Add("a..b@example.com")
	f.Add("@example.com")
	f.Add("a@b@example.com")
	f.Fuzz(func(t *testing.T, s string) {
		out, ok := NormalizeEmail(s)
		again, ok2 := NormalizeEmail(out)
		if again != out || ok2 != ok {
			t.Fatalf("not idempotent: %q -> %q (%v) -> %q (%v)", s, out, ok, again, ok2)
		}
		if !ok {
			return
		}
		if out != strings.ToLower(out) || out != strings.TrimSpace(out) {
			t.Fatalf("valid email not normalized: %q", out)
		}
		if len(out) > 254 || strings.Count(out, "@") != 1 {
			t.Fatalf("accepted malformed email: %q", out)
		}
		if strings.ContainsAny(out, " \t\r\n<>\"\\,;:()[]") {
			t.Fatalf("accepted email with unsafe characters: %q", out)
		}
	})
}

func FuzzValidators(f *testing.F) {
	f.Add("v1.AAAA.BBBB")
	f.Add("s2.AA.BB.CC.DD")
	f.Add("h1.AAAA.BBBB==")
	f.Add("123e4567-e89b-12d3-a456-426614174000")
	f.Add(" 123456 ")
	f.Fuzz(func(t *testing.T, s string) {
		if IsSmallCipher(s) && !IsCipher(s) {
			t.Fatalf("small cipher is not a cipher: %q", s)
		}
		if IsB64(s) && !IsB64Any(s) {
			t.Fatalf("IsB64 accepted what IsB64Any rejects: %q", s)
		}
		if IsUUID(s) && len(s) != 36 {
			t.Fatalf("UUID with wrong length: %q", s)
		}
		if IsToken(s) && strings.ContainsAny(s, "./+= \n") {
			t.Fatalf("token with unsafe characters: %q", s)
		}
		if IsCode(s) && len(strings.TrimSpace(s)) != 6 {
			t.Fatalf("code with wrong length: %q", s)
		}
		for _, check := range []func(string) bool{IsCipher, IsSealed, IsPublicKey, IsHybridPublicKey} {
			if check(s) && strings.ContainsAny(s, " \n\r\t\x00") {
				t.Fatalf("validator accepted whitespace or NUL: %q", s)
			}
		}
	})
}
