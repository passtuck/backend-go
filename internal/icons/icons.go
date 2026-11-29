package icons

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/passtuck/backend-go/internal/database"
)

const (
	iconTTL       = 7 * 24 * time.Hour
	missTTL       = 24 * time.Hour
	maxHTMLBytes  = 512 * 1024
	maxIconBytes  = 200 * 1024
	fetchDeadline = 8 * time.Second
	userAgent     = "Mozilla/5.0 (compatible; PasstuckIconFetcher/1.0)"
)

type Icon struct {
	ContentType string
	Data        []byte
}

var (
	domainLabel     = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	domainTLD       = regexp.MustCompile(`^([a-z]{2,63}|xn--[a-z0-9-]{1,59})$`)
	blockedSuffixes = []string{".local", ".localhost", ".internal", ".lan", ".home", ".corp", ".intranet"}
	blockedPrefixes = mustPrefixes(
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "64:ff9b::/96", "100::/64", "2001:db8::/32", "fc00::/7", "fe80::/10", "ff00::/8",
	)
)

func mustPrefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func ValidDomain(domain string) bool {
	if len(domain) < 4 || len(domain) > 253 {
		return false
	}
	for _, s := range blockedSuffixes {
		if strings.HasSuffix(domain, s) {
			return false
		}
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels[:len(labels)-1] {
		if !domainLabel.MatchString(l) {
			return false
		}
	}
	return domainTLD.MatchString(labels[len(labels)-1])
}

func BlockedAddress(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

type Service struct {
	db       *database.DB
	client   *http.Client
	fallback bool
	mu       sync.Mutex
	inflight map[string]*call
}

type call struct {
	done chan struct{}
	icon *Icon
}

func New(db *database.DB, fallback bool) *Service {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			if len(addrs) == 0 {
				return nil, errors.New("no address")
			}
			for _, a := range addrs {
				if BlockedAddress(a) {
					return nil, fmt.Errorf("blocked address for %s", host)
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(addrs[0].Unmap().String(), port))
		},
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
		DisableCompression:    true,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   fetchDeadline,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 4 {
				return errors.New("too many redirects")
			}
			return checkURL(req.URL)
		},
	}
	return &Service{db: db, client: client, fallback: fallback, inflight: map[string]*call{}}
}

func checkURL(u *url.URL) error {
	if u.Scheme != "https" || (u.Port() != "" && u.Port() != "443") {
		return errors.New("blocked url")
	}
	if _, err := netip.ParseAddr(strings.Trim(u.Hostname(), "[]")); err == nil {
		return errors.New("blocked url")
	}
	return nil
}

func (s *Service) Get(ctx context.Context, domain string) (*Icon, error) {
	var (
		contentType *string
		data        []byte
		fetchedAt   time.Time
	)
	err := s.db.QueryRow(ctx, `SELECT content_type, data, fetched_at FROM icon_cache WHERE domain = $1`, domain).Scan(&contentType, &data, &fetchedAt)
	if err != nil && err != pgx.ErrNoRows {
		return nil, err
	}
	if err == nil {
		ttl := missTTL
		if data != nil {
			ttl = iconTTL
		}
		if time.Since(fetchedAt) < ttl {
			if data != nil && contentType != nil {
				return &Icon{ContentType: *contentType, Data: data}, nil
			}
			return nil, nil
		}
	}
	s.mu.Lock()
	c, ok := s.inflight[domain]
	if !ok {
		c = &call{done: make(chan struct{})}
		s.inflight[domain] = c
		go func() {
			c.icon = s.load(domain)
			s.mu.Lock()
			delete(s.inflight, domain)
			s.mu.Unlock()
			close(c.done)
		}()
	}
	s.mu.Unlock()
	select {
	case <-c.done:
		return c.icon, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *Service) load(domain string) *Icon {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	icon := s.fetch(ctx, domain)
	var (
		ct   *string
		data []byte
	)
	if icon != nil {
		ct, data = &icon.ContentType, icon.Data
	}
	_, _ = s.db.Exec(ctx, `
		INSERT INTO icon_cache (domain, content_type, data, fetched_at) VALUES ($1, $2, $3, now())
		ON CONFLICT (domain) DO UPDATE SET content_type = EXCLUDED.content_type, data = EXCLUDED.data, fetched_at = now()`,
		domain, ct, data)
	return icon
}

func (s *Service) get(ctx context.Context, u *url.URL, maxBytes int64, truncate bool, accept string) (*url.URL, int, string, []byte, error) {
	if err := checkURL(u); err != nil {
		return nil, 0, "", nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, 0, "", nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", accept)
	req.Header.Set("Accept-Encoding", "identity")
	res, err := s.client.Do(req)
	if err != nil {
		return nil, 0, "", nil, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxBytes+1))
	if err != nil {
		return nil, 0, "", nil, err
	}
	if int64(len(body)) > maxBytes {
		if !truncate {
			return nil, 0, "", nil, errors.New("too large")
		}
		body = body[:maxBytes]
	}
	return res.Request.URL, res.StatusCode, res.Header.Get("Content-Type"), body, nil
}

func (s *Service) fetch(ctx context.Context, domain string) *Icon {
	var candidates []*url.URL
	page := &url.URL{Scheme: "https", Host: domain, Path: "/"}
	if final, status, ct, body, err := s.get(ctx, page, maxHTMLBytes, true, "text/html,application/xhtml+xml"); err == nil &&
		status == 200 && strings.Contains(strings.ToLower(ct), "html") {
		candidates = append(candidates, ParseIconLinks(string(body), final)...)
	}
	candidates = append(candidates, &url.URL{Scheme: "https", Host: domain, Path: "/favicon.ico"})
	seen := map[string]bool{}
	for _, u := range candidates {
		if seen[u.String()] || len(seen) >= 4 {
			continue
		}
		seen[u.String()] = true
		if icon := s.try(ctx, u); icon != nil {
			return icon
		}
	}
	if !s.fallback {
		return nil
	}
	for _, u := range FallbackURLs(domain) {
		if icon := s.try(ctx, u); icon != nil {
			return icon
		}
	}
	return nil
}

func (s *Service) try(ctx context.Context, u *url.URL) *Icon {
	var data []byte
	if u.Scheme == "data" {
		data = decodeDataURL(u.String())
	} else if _, status, _, body, err := s.get(ctx, u, maxIconBytes, false, "image/*"); err == nil && status == 200 {
		data = body
	}
	if data == nil {
		return nil
	}
	if ct := SniffImage(data); ct != "" {
		return &Icon{ContentType: ct, Data: data}
	}
	return nil
}

var dataURLRe = regexp.MustCompile(`(?s)^data:image/[\w.+-]+(;base64)?,(.*)$`)

func decodeDataURL(raw string) []byte {
	m := dataURLRe.FindStringSubmatch(raw)
	if m == nil {
		return nil
	}
	var data []byte
	if m[1] != "" {
		d, err := base64.StdEncoding.DecodeString(m[2])
		if err != nil {
			return nil
		}
		data = d
	} else {
		d, err := url.PathUnescape(m[2])
		if err != nil {
			return nil
		}
		data = []byte(d)
	}
	if len(data) > maxIconBytes {
		return nil
	}
	return data
}

func FallbackURLs(domain string) []*url.URL {
	domains := []string{domain}
	if labels := strings.Split(domain, "."); len(labels) > 2 {
		domains = append(domains, strings.Join(labels[len(labels)-2:], "."))
	}
	var out []*url.URL
	for _, d := range domains {
		out = append(out,
			&url.URL{Scheme: "https", Host: "icons.duckduckgo.com", Path: "/ip3/" + d + ".ico"},
			&url.URL{Scheme: "https", Host: "www.google.com", Path: "/s2/favicons", RawQuery: "domain=" + url.QueryEscape(d) + "&sz=64"},
		)
	}
	return out
}

var (
	linkTagRe = regexp.MustCompile(`(?i)<link\b[^>]*>`)
	attrRe    = regexp.MustCompile(`([a-zA-Z][\w:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))`)
	sizesRe   = regexp.MustCompile(`(?i)(\d+)x\d+`)
	entities  = strings.NewReplacer("&amp;", "&", "&quot;", `"`, "&#39;", "'", "&lt;", "<", "&gt;", ">")
)

func ParseIconLinks(html string, base *url.URL) []*url.URL {
	if len(html) > 300_000 {
		html = html[:300_000]
	}
	type scored struct {
		u     *url.URL
		score float64
	}
	var found []scored
	for _, tag := range linkTagRe.FindAllString(html, -1) {
		attrs := map[string]string{}
		for _, m := range attrRe.FindAllStringSubmatch(tag, -1) {
			attrs[strings.ToLower(m[1])] = m[2] + m[3] + m[4]
		}
		rels := strings.Fields(strings.ToLower(attrs["rel"]))
		apple, icon := false, false
		for _, r := range rels {
			if strings.HasPrefix(r, "apple-touch-icon") {
				apple = true
			}
			if r == "icon" {
				icon = true
			}
		}
		if (!apple && !icon) || attrs["href"] == "" {
			continue
		}
		u, err := base.Parse(entities.Replace(strings.TrimSpace(attrs["href"])))
		if err != nil || (u.Scheme != "https" && u.Scheme != "data") {
			continue
		}
		var score float64
		if strings.Contains(attrs["type"], "svg") || strings.HasSuffix(u.Path, ".svg") {
			score = 300
		} else {
			size := 32.0
			if apple {
				size = 180
			}
			if ms := sizesRe.FindAllStringSubmatch(attrs["sizes"], -1); len(ms) > 0 {
				size = 0
				for _, m := range ms {
					if n, _ := strconv.Atoi(m[1]); float64(n) > size {
						size = float64(n)
					}
				}
			}
			if size <= 256 {
				score = size
			} else {
				score = 256 - (size-256)/8
			}
		}
		found = append(found, scored{u, score})
	}
	sort.SliceStable(found, func(i, j int) bool { return found[i].score > found[j].score })
	out := make([]*url.URL, len(found))
	for i, f := range found {
		out[i] = f.u
	}
	return out
}

var svgRe = regexp.MustCompile(`(?is)^(?:<\?xml[^>]*>\s*)?(?:<!--.*?-->\s*)*(?:<!DOCTYPE svg[^>]*>\s*)?<svg[\s>]`)

func SniffImage(b []byte) string {
	if len(b) < 4 {
		return ""
	}
	switch {
	case bytes.HasPrefix(b, []byte{0x89, 'P', 'N', 'G'}):
		return "image/png"
	case bytes.HasPrefix(b, []byte{0, 0, 1, 0}):
		return "image/x-icon"
	case bytes.HasPrefix(b, []byte("GIF8")):
		return "image/gif"
	case bytes.HasPrefix(b, []byte{0xff, 0xd8, 0xff}):
		return "image/jpeg"
	case len(b) >= 12 && bytes.HasPrefix(b, []byte("RIFF")) && string(b[8:12]) == "WEBP":
		return "image/webp"
	}
	head := b
	if len(head) > 2048 {
		head = head[:2048]
	}
	text := strings.TrimLeft(strings.TrimPrefix(string(head), string([]byte{0xEF, 0xBB, 0xBF})), " \t\r\n")
	if svgRe.MatchString(text) {
		return "image/svg+xml"
	}
	return ""
}
