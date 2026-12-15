package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/passtuck/backend-go/internal/access"
	"github.com/passtuck/backend-go/internal/api"
	"github.com/passtuck/backend-go/internal/breach"
	"github.com/passtuck/backend-go/internal/config"
	"github.com/passtuck/backend-go/internal/database"
	"github.com/passtuck/backend-go/internal/events"
	"github.com/passtuck/backend-go/internal/icons"
	"github.com/passtuck/backend-go/internal/permissions"
	"github.com/passtuck/backend-go/internal/plans"
	"github.com/passtuck/backend-go/internal/security"
	"github.com/passtuck/backend-go/internal/sessions"
	"github.com/passtuck/backend-go/internal/status"
	"github.com/passtuck/backend-go/internal/telegram"
)

var version = "dev"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck())
	}
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println(version)
		return
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "passtuck:", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	log := newLogger(cfg.LogLevel)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	db, err := database.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := db.Migrate(ctx, log, permissions.MigrateLegacy); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	if err := plans.Load(ctx, db); err != nil {
		return fmt.Errorf("load plans: %w", err)
	}

	jwtSecret, err := db.Secret(ctx, "jwt")
	if err != nil {
		return fmt.Errorf("load signing key: %w", err)
	}
	signingKey, err := base64.StdEncoding.DecodeString(jwtSecret)
	if err != nil {
		return fmt.Errorf("decode signing key: %w", err)
	}
	preloginSecret, err := db.Secret(ctx, "prelogin")
	if err != nil {
		return fmt.Errorf("load prelogin secret: %w", err)
	}

	totpBox, err := security.NewSecretBox(cfg.TOTPKey)
	if err != nil {
		return fmt.Errorf("totp key: %w", err)
	}
	if totpBox == nil {
		log.Warn("TOTP_ENCRYPTION_KEY is not set: 2FA secrets are stored without encryption")
	} else if n, err := api.SealTOTPSecrets(ctx, db, totpBox); err != nil {
		return fmt.Errorf("seal totp secrets: %w", err)
	} else if n > 0 {
		log.Info("sealed existing 2FA secrets", "count", n)
	}

	hub := events.NewHub(db, log)
	bot := telegram.New(db, log, telegram.Options{Token: cfg.TelegramToken, AppURL: cfg.PublicURL, SupportChat: cfg.TelegramChat, Operators: cfg.RootOwners, OnSupport: func() { hub.User(events.SupportChannel, "support") }})
	sessionService := sessions.New(db, security.NewSigner(signingKey, cfg.TokenTTL), hub, cfg.SessionIdle)
	statusLog := log.With("component", "status")
	statusMonitor := status.NewMonitor(db.Pool, status.BuildComponents(status.Targets{
		SiteURL: cfg.SiteURL,
		AppURL:  cfg.PublicURL,
		SelfURL: selfURL(cfg.Addr),
		PingDB:  db.Ping,
	}), statusLog)
	statusRegions := status.NewRegions(db.Pool, status.ParseTargets(cfg.StatusRegions, cfg.SiteURL, cfg.PublicURL), cfg.Globalping, statusLog)
	if cfg.StatusMonitor {
		statusMonitor.Schedule(ctx)
		statusRegions.Schedule(ctx)
	}

	server := api.New(api.Deps{
		Config:         cfg,
		DB:             db,
		Guard:          access.NewGuard(db, hub),
		Hub:            hub,
		Sessions:       sessionService,
		Icons:          icons.New(db, cfg.IconFallback),
		Breach:         breach.New(),
		Log:            log,
		PreloginSecret: preloginSecret,
		Telegram:       bot,
		Status:         status.NewController(db.Pool, statusMonitor, statusRegions, statusLog),
		TOTPBox:        totpBox,
	})
	go bot.Run(ctx)

	go runJobs(ctx, log, func(ctx context.Context) {
		if err := api.PurgeTrash(ctx, db); err != nil {
			log.Error("purge trash", "error", err)
		}
		if err := sessionService.Cleanup(ctx); err != nil {
			log.Error("clean up sessions", "error", err)
		}
		if err := api.PurgeShares(ctx, db); err != nil {
			log.Error("purge shares", "error", err)
		}
		if err := server.PruneEvents(ctx); err != nil {
			log.Error("prune user events", "error", err)
		}
		if err := server.SyncOfferCodes(ctx); err != nil {
			log.Error("sync offer codes", "error", err)
		}
		if err := server.SyncPaddle(ctx); err != nil {
			log.Error("sync paddle catalog", "error", err)
		}
	}, time.Hour)
	go runJobs(ctx, log, func(context.Context) { server.Sweep() }, time.Minute)
	go runJobs(ctx, log, func(ctx context.Context) {
		if err := server.ReconcilePaddle(ctx); err != nil {
			log.Error("reconcile paddle", "error", err)
		}
	}, 5*time.Minute)

	httpServer := &http.Server{
		Addr:              cfg.Addr,
		Handler:           server.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	errCh := make(chan error, 1)
	go func() {
		log.Info("server listening", "addr", cfg.Addr, "version", version)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return httpServer.Shutdown(shutdownCtx)
}

func selfURL(addr string) string {
	_, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		port = "8080"
	}
	return "http://127.0.0.1:" + port + "/api/health"
}

func healthcheck() int {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	client := &http.Client{Timeout: 3 * time.Second}
	res, err := client.Get("http://127.0.0.1:" + port + "/api/health")
	if err != nil {
		return 1
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func runJobs(ctx context.Context, log *slog.Logger, job func(context.Context), every time.Duration) {
	defer func() {
		if v := recover(); v != nil {
			log.Error("background job panicked", "panic", v)
		}
	}()
	job(ctx)
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			job(ctx)
		}
	}
}

func newLogger(level string) *slog.Logger {
	var l slog.Level
	switch strings.ToLower(level) {
	case "debug", "trace":
		l = slog.LevelDebug
	case "warn":
		l = slog.LevelWarn
	case "error", "fatal":
		l = slog.LevelError
	default:
		l = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: l}))
}
