package breach

import (
	"context"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/passtuck/backend-go/internal/httpx"
)

const (
	cacheTTL    = time.Hour
	maxEntries  = 5000
	upstreamURL = "https://api.pwnedpasswords.com/range/"
)

type entry struct {
	at   time.Time
	body []byte
}

type Proxy struct {
	client *http.Client
	mu     sync.Mutex
	cache  map[string]entry
	order  []string
}

func New() *Proxy {
	return &Proxy{client: &http.Client{Timeout: 8 * time.Second}, cache: map[string]entry{}}
}

func (p *Proxy) Range(ctx context.Context, prefix string) ([]byte, error) {
	p.mu.Lock()
	if e, ok := p.cache[prefix]; ok && time.Since(e.at) < cacheTTL {
		p.mu.Unlock()
		return e.body, nil
	}
	p.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, upstreamURL+prefix, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Add-Padding", "true")
	req.Header.Set("User-Agent", "Passtuck")
	res, err := p.client.Do(req)
	if err != nil {
		return nil, httpx.Fail(502, "breach_unavailable")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, httpx.Fail(502, "breach_unavailable")
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return nil, httpx.Fail(502, "breach_unavailable")
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.cache[prefix]; !ok {
		p.order = append(p.order, prefix)
	}
	p.cache[prefix] = entry{at: time.Now(), body: body}
	for len(p.order) > maxEntries {
		delete(p.cache, p.order[0])
		p.order = p.order[1:]
	}
	return body, nil
}
