package config

import (
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	AppName        string
	Addr           string
	DatabaseURL    string
	WebDist        string
	AllowedOrigins []string
	TrustProxy     bool
	IconFallback   bool
	TokenTTL       time.Duration
	SessionIdle    time.Duration
	LogLevel       string
	RootOwners     []string
	GumroadSecret  string
	GumroadProduct string
	GumroadTest    bool
	GumroadToken   string
	GumroadProdID  string
	GumroadURL     string
	PaddleKey      string
	PaddleClient   string
	PaddleSecret   string
	TelegramToken  string
	TelegramChat   int64
	PublicURL      string
	SiteURL        string
	StatusMonitor  bool
	StatusRegions  string
	Globalping     string
	TurnstileKey   string
	TurnstileSite  string
	TOTPKey        []byte
	SecretKeyOff   bool
}

func Load() (Config, error) {
	ttl, err := parseDuration(env("TOKEN_TTL", "8h"))
	if err != nil {
		return Config{}, fmt.Errorf("TOKEN_TTL: %w", err)
	}
	idle, err := parseDuration(env("SESSION_IDLE", "30m"))
	if err != nil {
		return Config{}, fmt.Errorf("SESSION_IDLE: %w", err)
	}
	port, err := strconv.Atoi(env("PORT", "8080"))
	if err != nil || port <= 0 || port > 65535 {
		return Config{}, fmt.Errorf("PORT: invalid value %q", os.Getenv("PORT"))
	}
	var origins []string
	for _, o := range strings.Split(env("ALLOWED_ORIGINS", "app://passtuck"), ",") {
		if o = strings.TrimSpace(o); o != "" {
			origins = append(origins, o)
		}
	}
	var totpKey []byte
	if v := strings.TrimSpace(os.Getenv("TOTP_ENCRYPTION_KEY")); v != "" {
		totpKey, err = base64.StdEncoding.DecodeString(v)
		if err != nil || len(totpKey) != 32 {
			return Config{}, fmt.Errorf("TOTP_ENCRYPTION_KEY: want 32 bytes in base64")
		}
	}
	secretKey := strings.ToLower(strings.TrimSpace(env("SECRET_KEY", "on")))
	if secretKey != "on" && secretKey != "off" {
		return Config{}, fmt.Errorf("SECRET_KEY: want on or off")
	}
	return Config{
		TOTPKey:        totpKey,
		SecretKeyOff:   secretKey == "off",
		AppName:        env("APP_NAME", "Passtuck"),
		Addr:           net.JoinHostPort(os.Getenv("HOST"), strconv.Itoa(port)),
		DatabaseURL:    env("DATABASE_URL", "postgres://passtuck:passtuck@localhost:5432/passtuck"),
		WebDist:        env("WEB_DIST", defaultWebDist()),
		AllowedOrigins: origins,
		TrustProxy:     os.Getenv("TRUST_PROXY") == "true",
		IconFallback:   os.Getenv("ICON_FALLBACK") != "off",
		TokenTTL:       ttl,
		SessionIdle:    idle,
		LogLevel:       env("LOG_LEVEL", "info"),
		RootOwners:     rootOwners(),
		GumroadSecret:  secret("GUMROAD_PING_SECRET"),
		GumroadProduct: env("GUMROAD_PRODUCT", "qgexra"),
		GumroadTest:    os.Getenv("GUMROAD_ACCEPT_TEST") == "true",
		GumroadToken:   strings.TrimSpace(os.Getenv("GUMROAD_ACCESS_TOKEN")),
		GumroadProdID:  strings.TrimSpace(os.Getenv("GUMROAD_PRODUCT_ID")),
		GumroadURL:     env("GUMROAD_URL", "https://passtuck.gumroad.com/l/passtuck"),
		PaddleKey:      strings.TrimSpace(os.Getenv("PADDLE_API_KEY")),
		PaddleClient:   strings.TrimSpace(os.Getenv("PADDLE_CLIENT_TOKEN")),
		PaddleSecret:   strings.TrimSpace(os.Getenv("PADDLE_WEBHOOK_SECRET")),
		TelegramToken:  strings.TrimSpace(os.Getenv("TELEGRAM_BOT_TOKEN")),
		TelegramChat:   telegramChat(),
		PublicURL:      strings.TrimRight(env("PUBLIC_URL", "http://localhost:8080"), "/"),
		SiteURL:        strings.TrimRight(env("SITE_URL", "https://passtuck.com"), "/"),
		StatusMonitor:  os.Getenv("STATUS_MONITOR") != "off",
		StatusRegions:  strings.TrimSpace(os.Getenv("STATUS_REGIONS")),
		Globalping:     strings.TrimSpace(os.Getenv("GLOBALPING_TOKEN")),
		TurnstileKey:   strings.TrimSpace(os.Getenv("TURNSTILE_SECRET_KEY")),
		TurnstileSite:  strings.TrimSpace(os.Getenv("TURNSTILE_SITE_KEY")),
	}, nil
}

func telegramChat() int64 {
	id, _ := strconv.ParseInt(strings.TrimSpace(os.Getenv("TELEGRAM_SUPPORT_CHAT_ID")), 10, 64)
	return id
}

func rootOwners() []string {
	var out []string
	for _, e := range strings.Split(os.Getenv("ROOT_OWNER"), ",") {
		if e = strings.ToLower(strings.TrimSpace(e)); e != "" {
			out = append(out, e)
		}
	}
	return out
}

func secret(name string) string {
	t := strings.TrimSpace(os.Getenv(name))
	if len(t) < 32 {
		return ""
	}
	return t
}

func env(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return fallback
}

func defaultWebDist() string {
	exe, err := os.Executable()
	if err != nil {
		return "../app/dist"
	}
	return filepath.Join(filepath.Dir(exe), "..", "app", "dist")
}

func parseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if strings.HasSuffix(s, "d") {
		days, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err != nil || days <= 0 {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	return d, nil
}
