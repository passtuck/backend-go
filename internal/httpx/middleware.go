package httpx

import (
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"
)

const contentSecurityPolicy = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data: blob:; " +
	"connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors https://web.telegram.org https://webk.telegram.org https://webz.telegram.org; form-action 'self'"

const turnstileOrigin = "https://challenges.cloudflare.com"

var (
	csp       = contentSecurityPolicy
	frames    []string
	turnstile bool
)

func AllowFrames(origins ...string) {
	frames = frames[:0]
	for _, o := range origins {
		if o = strings.TrimRight(strings.TrimSpace(o), "/"); strings.HasPrefix(o, "https://") || strings.HasPrefix(o, "http://localhost") {
			frames = append(frames, o)
		}
	}
	buildCSP()
}

func AllowTurnstile() {
	turnstile = true
	buildCSP()
}

func buildCSP() {
	csp = contentSecurityPolicy
	list := slices.Clone(frames)
	if turnstile {
		csp = strings.Replace(csp, "script-src 'self'", "script-src 'self' "+turnstileOrigin, 1)
		list = append(list, turnstileOrigin)
	}
	if len(list) > 0 {
		csp += "; frame-src " + strings.Join(list, " ")
	}
}

func Chain(h http.Handler, middleware ...func(http.Handler) http.Handler) http.Handler {
	for i := len(middleware) - 1; i >= 0; i-- {
		h = middleware[i](h)
	}
	return h
}

type headerWriter struct {
	http.ResponseWriter
	api     bool
	https   bool
	written bool
	status  int
}

func (w *headerWriter) WriteHeader(status int) {
	if !w.written {
		w.written = true
		w.status = status
		h := w.Header()
		if h.Get("Content-Security-Policy") == "" {
			h.Set("Content-Security-Policy", csp)
		}
		h.Set("X-Content-Type-Options", "nosniff")
		if w.api {
			h.Set("X-Frame-Options", "DENY")
		}
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		if w.https {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		if w.api && h.Get("Cache-Control") == "" {
			h.Set("Cache-Control", "no-store")
		}
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *headerWriter) Write(b []byte) (int, error) {
	if !w.written {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

func (w *headerWriter) Flush() {
	if !w.written {
		w.WriteHeader(http.StatusOK)
	}
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *headerWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(&headerWriter{ResponseWriter: w, api: strings.HasPrefix(r.URL.Path, "/api/"), https: r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"}, r)
	})
}

func CORS(allowed []string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := r.Header.Get("Origin")
			if origin != "" && (slices.Contains(allowed, origin) || extensionOrigin(origin)) {
				h := w.Header()
				h.Set("Access-Control-Allow-Origin", origin)
				h.Set("Vary", "Origin")
				h.Set("Access-Control-Allow-Headers", "authorization, content-type")
				h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
				h.Set("Access-Control-Max-Age", "600")
			}
			if r.Method == http.MethodOptions && strings.HasPrefix(r.URL.Path, "/api/") {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func extensionOrigin(origin string) bool {
	for _, scheme := range []string{"chrome-extension://", "moz-extension://"} {
		if id, ok := strings.CutPrefix(origin, scheme); ok && id != "" && !strings.ContainsAny(id, "/:") {
			return true
		}
	}
	return false
}

func Logging(log *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
			next.ServeHTTP(sw, r)
			log.Info("request", "method", r.Method, "path", r.URL.Path, "status", sw.status,
				"duration_ms", time.Since(start).Milliseconds(), "ip", ClientIP(r))
		})
	}
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func Recover(log *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if v := recover(); v != nil {
					if v == http.ErrAbortHandler {
						panic(v)
					}
					log.Error("panic", "method", r.Method, "path", r.URL.Path, "panic", v)
					WriteError(w, Fail(500, "internal_error"))
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}
