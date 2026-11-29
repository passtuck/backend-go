package icons

import (
	"net/netip"
	"net/url"
	"testing"
)

func TestBlockedAddress(t *testing.T) {
	blocked := []string{"127.0.0.1", "10.1.2.3", "172.20.0.5", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0",
		"::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "fd00::1", "fe80::1"}
	for _, ip := range blocked {
		if !BlockedAddress(netip.MustParseAddr(ip)) {
			t.Errorf("%s must be blocked", ip)
		}
	}
	for _, ip := range []string{"140.82.121.4", "8.8.8.8", "2606:4700:4700::1111"} {
		if BlockedAddress(netip.MustParseAddr(ip)) {
			t.Errorf("%s must be allowed", ip)
		}
	}
}

func TestValidDomain(t *testing.T) {
	for _, d := range []string{"github.com", "mail.example.co.uk", "xn--80ak6aa92e.xn--p1ai"} {
		if !ValidDomain(d) {
			t.Errorf("%s must be valid", d)
		}
	}
	for _, d := range []string{"localhost", "printer.local", "db.internal", "127.0.0.1", "a", "foo_bar.com", "-x.com", "x.com/path"} {
		if ValidDomain(d) {
			t.Errorf("%s must be rejected", d)
		}
	}
}

func TestParseIconLinks(t *testing.T) {
	base, _ := url.Parse("https://example.com/app/")
	html := `
		<link rel="stylesheet" href="/a.css">
		<link rel="icon" href="/favicon-16.png" sizes="16x16">
		<link rel='apple-touch-icon' href='/apple.png'>
		<link href="icon.svg" rel="icon" type="image/svg+xml">
		<link rel="shortcut icon" href="https://cdn.example.com/f.ico?v=1&amp;x=2">`
	want := []string{
		"https://example.com/app/icon.svg",
		"https://example.com/apple.png",
		"https://cdn.example.com/f.ico?v=1&x=2",
		"https://example.com/favicon-16.png",
	}
	got := ParseIconLinks(html, base)
	if len(got) != len(want) {
		t.Fatalf("got %d links, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("link %d: got %s, want %s", i, got[i], want[i])
		}
	}

	unsafe := `<link rel="icon" href="http://example.com/a.png"><link rel="icon" href="javascript:alert(1)">`
	if links := ParseIconLinks(unsafe, base); len(links) != 0 {
		t.Errorf("insecure links must be ignored, got %v", links)
	}
}

func TestSniffImage(t *testing.T) {
	cases := map[string]string{
		string([]byte{0x89, 0x50, 0x4e, 0x47, 0, 0}):                                "image/png",
		string([]byte{0, 0, 1, 0, 1, 0}):                                            "image/x-icon",
		"<?xml version=\"1.0\"?>\n<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>": "image/svg+xml",
		"<!doctype html><html><body>404</body></html>":                              "",
	}
	for in, want := range cases {
		if got := SniffImage([]byte(in)); got != want {
			t.Errorf("SniffImage(%q) = %q, want %q", in[:min(len(in), 20)], got, want)
		}
	}
}

func TestFallbackURLs(t *testing.T) {
	got := FallbackURLs("sso.godaddy.com")
	want := []string{
		"https://icons.duckduckgo.com/ip3/sso.godaddy.com.ico",
		"https://www.google.com/s2/favicons?domain=sso.godaddy.com&sz=64",
		"https://icons.duckduckgo.com/ip3/godaddy.com.ico",
		"https://www.google.com/s2/favicons?domain=godaddy.com&sz=64",
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("url %d: got %s, want %s", i, got[i], want[i])
		}
	}
	if n := len(FallbackURLs("godaddy.com")); n != 2 {
		t.Errorf("second-level domain: got %d urls, want 2", n)
	}
}
