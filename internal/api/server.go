package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/passtuck/backend-go/internal/access"
	"github.com/passtuck/backend-go/internal/breach"
	"github.com/passtuck/backend-go/internal/config"
	"github.com/passtuck/backend-go/internal/database"
	"github.com/passtuck/backend-go/internal/events"
	"github.com/passtuck/backend-go/internal/httpx"
	"github.com/passtuck/backend-go/internal/icons"
	"github.com/passtuck/backend-go/internal/paddle"
	"github.com/passtuck/backend-go/internal/security"
	"github.com/passtuck/backend-go/internal/sessions"
	"github.com/passtuck/backend-go/internal/status"
	"github.com/passtuck/backend-go/internal/telegram"
)

type Deps struct {
	Config         config.Config
	DB             *database.DB
	Guard          *access.Guard
	Hub            *events.Hub
	Sessions       *sessions.Service
	Icons          *icons.Service
	Breach         *breach.Proxy
	Log            *slog.Logger
	PreloginSecret string
	Telegram       *telegram.Bot
	Status         *status.Controller
	TOTPBox        *security.SecretBox
}

const (
	loginFailWindow = 15 * time.Minute
	maxLoginFails   = 10
)

type Server struct {
	Deps
	router     *httpx.Router
	loginFails *httpx.RateLimiter
	paddle     *paddle.Client
	pcat       paddleCatalog
	pips       paddleIPs
	captchaURL string
}

func New(d Deps) *Server {
	s := &Server{Deps: d, router: httpx.NewRouter(d.Sessions, d.Log), loginFails: httpx.NewRateLimiter(loginFailWindow), captchaURL: turnstileVerifyURL}
	if d.Config.PaddleKey != "" {
		s.paddle = paddle.New(d.Config.PaddleKey)
		httpx.AllowFrames(d.Config.SiteURL)
	}
	if s.captchaEnabled() {
		httpx.AllowTurnstile()
	}
	s.routes()
	return s
}

func (s *Server) Limiter() *httpx.RateLimiter { return s.router.Limiter() }

func (s *Server) Sweep() {
	s.router.Limiter().Sweep()
	s.loginFails.Sweep()
}

func (s *Server) Handler() http.Handler {
	mux := s.router.Mux()
	mux.Handle("/", s.fallback())
	return httpx.Chain(mux,
		httpx.ResolveIP(s.Config.TrustProxy),
		httpx.Recover(s.Log),
		httpx.Logging(s.Log),
		httpx.SecurityHeaders,
		httpx.CORS(s.Config.AllowedOrigins),
	)
}

func (s *Server) routes() {
	r := s.router
	r.Handle("GET /api/health", s.health, httpx.Public())
	r.Handle("GET /api/events", s.events, httpx.Limit(60), httpx.Banned())
	r.Handle("GET /api/icon/{domain}", s.icon)
	if s.Status != nil {
		r.Handle("GET /api/status", s.Status.Report, httpx.Public(), httpx.Limit(120))
		r.Handle("GET /api/status/incidents", s.Status.History, httpx.Public(), httpx.Limit(60))
		r.Handle("GET /api/status/incidents/{id}", s.Status.Incident, httpx.Public(), httpx.Limit(60))
	}
	s.authRoutes(r)
	s.accountRoutes(r)
	s.offlineRoutes(r)
	s.extensionRoutes(r)
	s.orgRoutes(r)
	s.vaultRoutes(r)
	s.changeRoutes(r)
	s.unlockRoutes(r)
	s.requestRoutes(r)
	s.profileRoutes(r)
	s.adminRoutes(r)
	s.rootRoutes(r)
	s.chatRoutes(r)
	s.billingRoutes(r)
	s.paddleRoutes(r)
	s.providerRoutes(r)
	s.shareRoutes(r)
	s.promoRoutes(r)
	s.supportRoutes(r)
	s.banRoutes(r)
	s.telegramRoutes(r)
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) error {
	if r.URL.Query().Get("deep") == "1" {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		if err := s.DB.Ping(ctx); err != nil {
			httpx.WriteJSON(w, 503, map[string]any{"ok": false, "database": false})
			return nil
		}
		httpx.WriteJSON(w, 200, map[string]any{"ok": true, "database": true})
		return nil
	}
	httpx.WriteJSON(w, 200, httpx.OK)
	return nil
}

func (s *Server) events(w http.ResponseWriter, r *http.Request) error {
	return s.stream(w, r, httpx.UserID(r))
}

func (s *Server) stream(w http.ResponseWriter, r *http.Request, channel string) error {
	flusher, ok := w.(http.Flusher)
	if !ok {
		return fmt.Errorf("streaming unsupported")
	}
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprint(w, ": ok\n\n")
	flusher.Flush()

	ch, unsubscribe := s.Hub.Subscribe(channel)
	defer unsubscribe()
	ping := time.NewTicker(25 * time.Second)
	defer ping.Stop()
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	for {
		select {
		case <-r.Context().Done():
			return nil
		case <-ping.C:
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
				return nil
			}
			s.Sessions.Touch(r.Context(), httpx.SessionID(r))
			flusher.Flush()
		case e := <-ch:
			data, _ := json.Marshal(e)
			if _, err := fmt.Fprintf(w, "data: %s\n\n", data); err != nil {
				return nil
			}
			flusher.Flush()
		}
	}
}

func (s *Server) icon(w http.ResponseWriter, r *http.Request) error {
	domain := strings.ToLower(r.PathValue("domain"))
	if len(domain) > 253 || !icons.ValidDomain(domain) {
		return httpx.ErrInvalidRequest
	}
	icon, err := s.Icons.Get(r.Context(), domain)
	if err != nil {
		return err
	}
	if icon == nil {
		return httpx.Fail(404, "icon_not_found")
	}
	h := w.Header()
	h.Set("Content-Type", icon.ContentType)
	h.Set("Cache-Control", "private, max-age=604800")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(icon.Data)
	return nil
}

func (s *Server) fallback() http.Handler {
	dist := s.Config.WebDist
	index := filepath.Join(dist, "index.html")
	_, statErr := os.Stat(index)
	hasWeb := statErr == nil
	if !hasWeb {
		s.Log.Warn("web client build not found, serving API only", "path", dist)
	}
	files := http.FileServer(http.Dir(dist))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") || !hasWeb || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
			httpx.WriteError(w, httpx.ErrNotFound)
			return
		}
		clean := filepath.Clean("/" + r.URL.Path)
		if clean != "/" {
			if info, err := os.Stat(filepath.Join(dist, filepath.FromSlash(clean))); err == nil && !info.IsDir() {
				if strings.HasPrefix(clean, "/assets/") {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				} else {
					w.Header().Set("Cache-Control", "no-cache")
				}
				files.ServeHTTP(w, r)
				return
			}
		}
		w.Header().Set("Cache-Control", "no-cache")
		http.ServeFile(w, r, index)
	})
}
