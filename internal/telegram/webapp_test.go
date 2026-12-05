package telegram

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

func sign(token string, values url.Values) string {
	pairs := []string{}
	for k := range values {
		pairs = append(pairs, k+"="+values.Get(k))
	}
	sort.Strings(pairs)
	secret := hmac.New(sha256.New, []byte("WebAppData"))
	secret.Write([]byte(token))
	mac := hmac.New(sha256.New, secret.Sum(nil))
	mac.Write([]byte(strings.Join(pairs, "\n")))
	values.Set("hash", hex.EncodeToString(mac.Sum(nil)))
	return values.Encode()
}

func TestVerifyInitData(t *testing.T) {
	const token = "123:abc"
	now := time.Unix(1_800_000_000, 0)
	v := url.Values{}
	v.Set("auth_date", strconv.FormatInt(now.Add(-time.Minute).Unix(), 10))
	v.Set("query_id", "AAE")
	v.Set("user", `{"id":42,"first_name":"Марія","username":"maria"}`)
	raw := sign(token, v)

	id, err := VerifyInitData(token, raw, now)
	if err != nil || id != 42 {
		t.Fatalf("valid init data rejected: %v %d", err, id)
	}
	if _, err := VerifyInitData("999:other", raw, now); err == nil {
		t.Fatal("accepted data signed with another bot token")
	}
	if _, err := VerifyInitData(token, strings.Replace(raw, "maria", "admin", 1), now); err == nil {
		t.Fatal("accepted tampered data")
	}
	if _, err := VerifyInitData(token, raw, now.Add(25*time.Hour)); err == nil {
		t.Fatal("accepted expired data")
	}
	if _, err := VerifyInitData(token, "", now); err == nil {
		t.Fatal("accepted empty data")
	}
}
