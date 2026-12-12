package telegram

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

var ErrInitData = errors.New("invalid telegram init data")

const InitDataMaxAge = 24 * time.Hour

func VerifyInitData(botToken, raw string, now time.Time) (int64, error) {
	if botToken == "" || raw == "" || len(raw) > 8192 {
		return 0, ErrInitData
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return 0, ErrInitData
	}
	hash := values.Get("hash")
	if hash == "" {
		return 0, ErrInitData
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		if k != "hash" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	pairs := make([]string, len(keys))
	for i, k := range keys {
		pairs[i] = k + "=" + values.Get(k)
	}
	secret := hmac.New(sha256.New, []byte("WebAppData"))
	secret.Write([]byte(botToken))
	mac := hmac.New(sha256.New, secret.Sum(nil))
	mac.Write([]byte(strings.Join(pairs, "\n")))
	want := mac.Sum(nil)
	got, err := hex.DecodeString(hash)
	if err != nil || !hmac.Equal(want, got) {
		return 0, ErrInitData
	}
	authDate, err := strconv.ParseInt(values.Get("auth_date"), 10, 64)
	if err != nil {
		return 0, ErrInitData
	}
	at := time.Unix(authDate, 0)
	if now.Sub(at) > InitDataMaxAge || at.Sub(now) > time.Minute {
		return 0, ErrInitData
	}
	var user struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal([]byte(values.Get("user")), &user); err != nil || user.ID == 0 {
		return 0, ErrInitData
	}
	return user.ID, nil
}

func (b *Bot) VerifyInitData(raw string) (int64, error) {
	if b == nil {
		return 0, ErrInitData
	}
	return VerifyInitData(b.client.token, raw, time.Now())
}
