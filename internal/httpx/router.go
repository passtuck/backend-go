package httpx

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"
)

type HandlerFunc func(w http.ResponseWriter, r *http.Request) error

type Authenticator interface {
	Authenticate(ctx context.Context, r *http.Request) (userID, sessionID string, err error)
}

type Scoper interface {
	Scope(sessionID string) string
}

const (
	scopeBan       = "ban"
	scopeBanBackup = "ban-backup"
)

type ctxKey int

const (
	userKey ctxKey = iota
	sessionKey
	ipKey
)

func UserID(r *http.Request) string    { s, _ := r.Context().Value(userKey).(string); return s }
func SessionID(r *http.Request) string { s, _ := r.Context().Value(sessionKey).(string); return s }
func ClientIP(r *http.Request) string  { s, _ := r.Context().Value(ipKey).(string); return s }

func WithUser(r *http.Request, userID, sessionID string) *http.Request {
	ctx := context.WithValue(r.Context(), userKey, userID)
	ctx = context.WithValue(ctx, sessionKey, sessionID)
	return r.WithContext(ctx)
}

type route struct {
	auth      bool
	limit     int
	bodyLimit int64
	banned    string
}

type Option func(*route)

func Public() Option             { return func(r *route) { r.auth = false } }
func Limit(perMinute int) Option { return func(r *route) { r.limit = perMinute } }
func Body(bytes int64) Option    { return func(r *route) { r.bodyLimit = bytes } }
func Banned() Option             { return func(r *route) { r.banned = scopeBan } }
func BannedBackup() Option       { return func(r *route) { r.banned = scopeBanBackup } }

func bannedAllowed(route, scope string) bool {
	switch scope {
	case "":
		return true
	case scopeBan:
		return route == scopeBan
	case scopeBanBackup:
		return route == scopeBan || route == scopeBanBackup
	}
	return false
}

type Router struct {
	mux     *http.ServeMux
	auth    Authenticator
	limiter *RateLimiter
	log     *slog.Logger
}

const (
	DefaultLimit     = 600
	DefaultBodyLimit = 25 * 1024 * 1024
)

func NewRouter(auth Authenticator, log *slog.Logger) *Router {
	return &Router{mux: http.NewServeMux(), auth: auth, limiter: NewRateLimiter(time.Minute), log: log}
}

func (rt *Router) Limiter() *RateLimiter { return rt.limiter }

func (rt *Router) Mux() *http.ServeMux { return rt.mux }

func (rt *Router) Handle(pattern string, h HandlerFunc, opts ...Option) {
	cfg := route{auth: true, limit: DefaultLimit, bodyLimit: DefaultBodyLimit}
	for _, o := range opts {
		o(&cfg)
	}
	rt.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		if !rt.limiter.Allow(pattern+"|"+ClientIP(r), cfg.limit) {
			WriteError(w, ErrRateLimited)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, cfg.bodyLimit)
		if cfg.auth {
			userID, sessionID, err := rt.auth.Authenticate(r.Context(), r)
			if err != nil {
				rt.fail(w, r, err)
				return
			}
			scope := ""
			if sc, ok := rt.auth.(Scoper); ok {
				scope = sc.Scope(sessionID)
			}
			if !bannedAllowed(cfg.banned, scope) {
				WriteError(w, Fail(403, "banned"))
				return
			}
			r = WithUser(r, userID, sessionID)
		}
		if err := h(w, r); err != nil {
			rt.fail(w, r, err)
		}
	})
}

func (rt *Router) fail(w http.ResponseWriter, r *http.Request, err error) {
	if e, ok := AsError(err); ok {
		WriteError(w, e)
		return
	}
	if r.Context().Err() != nil {
		return
	}
	rt.log.Error("request failed", "method", r.Method, "path", r.URL.Path, "error", err)
	WriteError(w, Fail(500, "internal_error"))
}

func ResolveIP(trustProxy bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := remoteIP(r.RemoteAddr)
			if trustProxy {
				if hops := r.Header.Values("X-Forwarded-For"); len(hops) > 0 {
					parts := strings.Split(hops[len(hops)-1], ",")
					if last := strings.TrimSpace(parts[len(parts)-1]); last != "" {
						ip = last
					}
				}
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ipKey, ip)))
		})
	}
}

func remoteIP(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		return ip.To4().String()
	}
	return host
}
