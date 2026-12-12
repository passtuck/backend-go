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

const fuzzBotToken = "123456:fuzz-token"

var fuzzNow = time.Unix(1_800_000_000, 0)

func signSpec(token string, values url.Values) string {
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	lines := make([]string, len(keys))
	for i, k := range keys {
		lines[i] = k + "=" + values.Get(k)
	}
	secret := hmac.New(sha256.New, []byte("WebAppData"))
	secret.Write([]byte(token))
	mac := hmac.New(sha256.New, secret.Sum(nil))
	mac.Write([]byte(strings.Join(lines, "\n")))
	values.Set("hash", hex.EncodeToString(mac.Sum(nil)))
	return values.Encode()
}

func FuzzVerifyInitData(f *testing.F) {
	valid := signSpec(fuzzBotToken, url.Values{
		"auth_date": {strconv.FormatInt(fuzzNow.Unix(), 10)},
		"user":      {`{"id":42,"first_name":"A"}`},
		"query_id":  {"AAH"},
	})
	f.Add(valid)
	f.Add("")
	f.Add("hash=00")
	f.Add("user=%7B%22id%22%3A1%7D&auth_date=1&hash=zz")
	f.Fuzz(func(t *testing.T, raw string) {
		id, err := VerifyInitData(fuzzBotToken, raw, fuzzNow)
		if err != nil {
			return
		}
		if id == 0 {
			t.Fatalf("accepted init data with zero user id: %q", raw)
		}
		values, perr := url.ParseQuery(raw)
		if perr != nil {
			t.Fatalf("accepted unparsable init data: %q", raw)
		}
		got := values.Get("hash")
		values.Del("hash")
		want := url.Values{}
		for k := range values {
			want.Set(k, values.Get(k))
		}
		expected, _ := url.ParseQuery(signSpec(fuzzBotToken, want))
		wantMAC, _ := hex.DecodeString(expected.Get("hash"))
		gotMAC, _ := hex.DecodeString(got)
		if !hmac.Equal(wantMAC, gotMAC) {
			t.Fatalf("accepted init data whose hash does not match the spec: %q", raw)
		}
	})
}

func FuzzInitDataRoundTrip(f *testing.F) {
	f.Add(int64(42), int64(0), "query_id", "AAH")
	f.Add(int64(-7), int64(-3600), "start_param", "x")
	f.Add(int64(1), int64(90_000), "a", "b")
	f.Add(int64(0), int64(0), "chat_type", "private")
	f.Add(int64(5), int64(0), "user!", "x")
	f.Fuzz(func(t *testing.T, userID, age int64, key, val string) {
		if key == "hash" || key == "user" || key == "auth_date" {
			return
		}
		authDate := fuzzNow.Unix() - age
		values := url.Values{
			"auth_date": {strconv.FormatInt(authDate, 10)},
			"user":      {`{"id":` + strconv.FormatInt(userID, 10) + `}`},
			key:         {val},
		}
		raw := signSpec(fuzzBotToken, values)
		id, err := VerifyInitData(fuzzBotToken, raw, fuzzNow)
		at := time.Unix(authDate, 0)
		fresh := fuzzNow.Sub(at) <= InitDataMaxAge && at.Sub(fuzzNow) <= time.Minute
		shouldAccept := userID != 0 && fresh && len(raw) <= 8192
		if shouldAccept && (err != nil || id != userID) {
			t.Fatalf("rejected valid init data (id=%d age=%d key=%q): %v", userID, age, key, err)
		}
		if !shouldAccept && err == nil {
			t.Fatalf("accepted invalid init data (id=%d age=%d)", userID, age)
		}
		if err == nil {
			if _, err := VerifyInitData("999:other-token", raw, fuzzNow); err == nil {
				t.Fatal("init data accepted under a different bot token")
			}
		}
	})
}
