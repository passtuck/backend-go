package httpx

import (
	"regexp"
	"strings"
)

var (
	b64Re       = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)
	cipherRe    = regexp.MustCompile(`^v1\.[A-Za-z0-9+/=]+\.[A-Za-z0-9+/=]+$`)
	sealedRe    = regexp.MustCompile(`^(s1|s2\.[A-Za-z0-9+/=]+)\.[A-Za-z0-9+/=]+\.[A-Za-z0-9+/=]+\.[A-Za-z0-9+/=]+$`)
	hybridKeyRe = regexp.MustCompile(`^h1\.[A-Za-z0-9+/]+={0,2}\.[A-Za-z0-9+/]+={0,2}$`)
	uuidRe      = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	tokenRe     = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	codeRe      = regexp.MustCompile(`^\d{6}$`)
	emailLocal  = regexp.MustCompile(`^[A-Za-z0-9_'+\-.]*[A-Za-z0-9_+-]$`)
	emailDomain = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9-]*\.)+[A-Za-z]{2,}$`)
)

func Require(ok bool) error {
	if ok {
		return nil
	}
	return ErrInvalidRequest
}

func NormalizeEmail(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) > 254 {
		return s, false
	}
	at := strings.LastIndex(s, "@")
	if at <= 0 {
		return s, false
	}
	local, domain := s[:at], s[at+1:]
	if strings.HasPrefix(local, ".") || strings.Contains(local, "..") || !emailLocal.MatchString(local) {
		return s, false
	}
	return s, emailDomain.MatchString(domain)
}

func IsB64(s string) bool { return len(s) <= 512 && b64Re.MatchString(s) }
func IsPublicKey(s string) bool {
	return (len(s) <= 1024 && b64Re.MatchString(s)) || IsHybridPublicKey(s)
}
func IsHybridPublicKey(s string) bool {
	return len(s) <= 4096 && hybridKeyRe.MatchString(s)
}
func IsCipher(s string) bool      { return len(s) <= 20*1024*1024 && cipherRe.MatchString(s) }
func IsSmallCipher(s string) bool { return len(s) <= 64*1024 && cipherRe.MatchString(s) }
func IsSealed(s string) bool      { return len(s) <= 5*1024*1024 && sealedRe.MatchString(s) }
func IsUUID(s string) bool        { return uuidRe.MatchString(s) }
func IsToken(s string) bool       { return len(s) >= 20 && len(s) <= 128 && tokenRe.MatchString(s) }
func IsCode(s string) bool        { return codeRe.MatchString(strings.TrimSpace(s)) }

func OptionalUUID(s *string) bool { return s == nil || IsUUID(*s) }

type KDF struct {
	Alg         string `json:"alg"`
	MemoryKiB   int    `json:"memoryKiB"`
	Iterations  int    `json:"iterations"`
	Parallelism int    `json:"parallelism"`
}

func (k KDF) Valid() bool {
	return k.Alg == "argon2id" &&
		k.MemoryKiB >= 19456 && k.MemoryKiB <= 1048576 &&
		k.Iterations >= 2 && k.Iterations <= 20 &&
		k.Parallelism >= 1 && k.Parallelism <= 16
}

func OneOf(s string, options ...string) bool {
	for _, o := range options {
		if s == o {
			return true
		}
	}
	return false
}

func IsB64Any(s string) bool { return b64Re.MatchString(s) }
