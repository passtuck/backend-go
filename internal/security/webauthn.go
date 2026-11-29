package security

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/url"
)

const (
	AlgES256 = -7
	AlgEdDSA = -8
	AlgRS256 = -257
)

var ErrWebAuthn = errors.New("webauthn: invalid")

type clientData struct {
	Type      string `json:"type"`
	Challenge string `json:"challenge"`
	Origin    string `json:"origin"`
}

func ParseClientData(raw []byte, wantType string) (origin, challenge string, err error) {
	var c clientData
	if json.Unmarshal(raw, &c) != nil || c.Type != wantType || c.Origin == "" {
		return "", "", ErrWebAuthn
	}
	return c.Origin, c.Challenge, nil
}

func ParsePasskeyKey(spki []byte, alg int) error {
	pub, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return ErrWebAuthn
	}
	switch pub.(type) {
	case *ecdsa.PublicKey:
		if alg == AlgES256 {
			return nil
		}
	case ed25519.PublicKey:
		if alg == AlgEdDSA {
			return nil
		}
	case *rsa.PublicKey:
		if alg == AlgRS256 {
			return nil
		}
	}
	return ErrWebAuthn
}

func VerifyAssertion(spki []byte, alg int, origin string, authData, clientDataJSON, sig []byte) (uint32, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" || len(authData) < 37 {
		return 0, ErrWebAuthn
	}
	rpHash := sha256.Sum256([]byte(u.Hostname()))
	if subtle.ConstantTimeCompare(authData[:32], rpHash[:]) != 1 {
		return 0, ErrWebAuthn
	}
	const flagUP, flagUV = 0x01, 0x04
	if authData[32]&flagUP == 0 || authData[32]&flagUV == 0 {
		return 0, ErrWebAuthn
	}
	cdHash := sha256.Sum256(clientDataJSON)
	signed := append(append([]byte{}, authData...), cdHash[:]...)
	pub, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return 0, ErrWebAuthn
	}
	ok := false
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		h := sha256.Sum256(signed)
		ok = alg == AlgES256 && ecdsa.VerifyASN1(k, h[:], sig)
	case ed25519.PublicKey:
		ok = alg == AlgEdDSA && ed25519.Verify(k, signed, sig)
	case *rsa.PublicKey:
		h := sha256.Sum256(signed)
		ok = alg == AlgRS256 && rsa.VerifyPKCS1v15(k, crypto.SHA256, h[:], sig) == nil
	}
	if !ok {
		return 0, ErrWebAuthn
	}
	return binary.BigEndian.Uint32(authData[33:37]), nil
}
