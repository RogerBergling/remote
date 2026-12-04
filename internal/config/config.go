// Package config loads and validates the server configuration.
//
// The important security rule in this package is the admin-origin check:
// WebAuthn requires a secure context, so an admin origin that is plain HTTP
// and not localhost is rejected at startup. Backend service ports may still be
// plain HTTP behind the edge.
package config

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// Config is the complete runtime configuration.
type Config struct {
	Env           string
	PublicOrigin  string
	AdminOrigins  []string
	WebAuthnRPIDs []string
	RPDisplayName string
	ListenPublic  string
	ListenAdmin   string
	ListenHealth  string
	DatabasePath  string
	SessionKey    []byte
	TicketKey     []byte
	STUNURLs      []string
	TURNURLs      []string
	TURNSecret    string
	ForceRelay    bool
	DemoMode      bool
	SupportName   string
	SMTPHost      string
	SMTPPort      int
	SMTPFrom      string
	SMTPTo        string
	SMTPUsername  string
	SMTPPassword  string
	// SMTPTLS is auto, starttls, or none. Auto uses STARTTLS when offered and
	// falls back to plaintext if the handshake fails.
	SMTPTLS                   string
	SMTPTLSServerName         string
	SMTPTLSInsecureSkipVerify bool
	// AllowInsecureAdminOrigin is a test-only escape hatch. It lets the server
	// start with a plain-HTTP admin origin; browsers still refuse WebAuthn on
	// that origin.
	AllowInsecureAdminOrigin bool
	LogLevel                 string
	Warnings                 []string
}

// Load reads configuration from the environment and validates it.
func Load() (*Config, error) {
	cfg := &Config{
		Env:                       env("APP_ENV", "development"),
		PublicOrigin:              env("PUBLIC_ORIGIN", "http://localhost:8080"),
		AdminOrigins:              splitList(env("ADMIN_ORIGINS", "http://localhost:8081")),
		WebAuthnRPIDs:             splitList(env("WEBAUTHN_RP_IDS", "localhost")),
		RPDisplayName:             env("RP_DISPLAY_NAME", "Remote"),
		ListenPublic:              env("LISTEN_PUBLIC", "127.0.0.1:8080"),
		ListenAdmin:               env("LISTEN_ADMIN", "127.0.0.1:8081"),
		ListenHealth:              env("LISTEN_HEALTH", "127.0.0.1:8082"),
		DatabasePath:              env("DATABASE_PATH", "./data/remote.db"),
		STUNURLs:                  splitList(env("STUN_URLS", "")),
		TURNURLs:                  splitList(env("TURN_URLS", "")),
		TURNSecret:                env("TURN_SECRET", ""),
		ForceRelay:                envBool("TURN_FORCE_RELAY", false),
		DemoMode:                  envBool("DEMO_MODE", false),
		SupportName:               env("SUPPORT_NAME", "Support"),
		SMTPHost:                  env("SMTP_HOST", ""),
		SMTPPort:                  envInt("SMTP_PORT", 25),
		SMTPFrom:                  env("SMTP_FROM", ""),
		SMTPTo:                    env("SMTP_TO", ""),
		SMTPUsername:              env("SMTP_USERNAME", ""),
		SMTPPassword:              env("SMTP_PASSWORD", ""),
		SMTPTLS:                   strings.ToLower(env("SMTP_TLS", "auto")),
		SMTPTLSServerName:         env("SMTP_TLS_SERVER_NAME", ""),
		SMTPTLSInsecureSkipVerify: envBool("SMTP_TLS_INSECURE_SKIP_VERIFY", false),
		AllowInsecureAdminOrigin:  envBool("ALLOW_INSECURE_ADMIN_ORIGIN", false),
		LogLevel:                  strings.ToLower(env("LOG_LEVEL", "info")),
	}

	if cfg.Env != "development" && cfg.Env != "production" {
		return nil, fmt.Errorf("APP_ENV must be development or production, got %q", cfg.Env)
	}
	if cfg.ListenPublic == cfg.ListenAdmin ||
		cfg.ListenPublic == cfg.ListenHealth ||
		cfg.ListenAdmin == cfg.ListenHealth {
		return nil, errors.New("LISTEN_PUBLIC, LISTEN_ADMIN, and LISTEN_HEALTH must differ")
	}

	publicOrigin, err := normalizeOrigin(cfg.PublicOrigin)
	if err != nil {
		return nil, fmt.Errorf("PUBLIC_ORIGIN: %w", err)
	}
	cfg.PublicOrigin = publicOrigin

	for i, origin := range cfg.AdminOrigins {
		normalized, err := normalizeOrigin(origin)
		if err != nil {
			return nil, fmt.Errorf("ADMIN_ORIGINS[%d]: %w", i, err)
		}
		cfg.AdminOrigins[i] = normalized
	}
	if len(cfg.AdminOrigins) == 0 {
		return nil, errors.New("ADMIN_ORIGINS must contain at least one origin")
	}

	for i, rp := range cfg.WebAuthnRPIDs {
		if err := validateRPID(rp); err != nil {
			return nil, fmt.Errorf("WEBAUTHN_RP_IDS[%d]: %w", i, err)
		}
	}
	if len(cfg.WebAuthnRPIDs) == 0 {
		return nil, errors.New("WEBAUTHN_RP_IDS must contain at least one RP ID")
	}

	if err := validateAdminWebAuthnOrigins(cfg.AdminOrigins, cfg.WebAuthnRPIDs, cfg.AllowInsecureAdminOrigin); err != nil {
		return nil, err
	}
	if cfg.AllowInsecureAdminOrigin {
		for _, origin := range cfg.AdminOrigins {
			if isInsecureNonLocal(origin) {
				cfg.Warnings = append(cfg.Warnings,
					"ALLOW_INSECURE_ADMIN_ORIGIN is enabled for "+origin+
						"; WebAuthn/passkeys will NOT work in a browser on that origin")
			}
		}
	}

	if isInsecureNonLocal(publicOrigin) {
		cfg.Warnings = append(cfg.Warnings,
			"PUBLIC_ORIGIN is plain HTTP on a non-localhost host; use HTTPS in production")
	}

	if err := loadSecrets(cfg); err != nil {
		return nil, err
	}
	if string(cfg.SessionKey) == string(cfg.TicketKey) {
		return nil, errors.New("SESSION_KEY and TICKET_HMAC_KEY must differ")
	}
	if !validLogLevel(cfg.LogLevel) {
		return nil, fmt.Errorf("LOG_LEVEL must be debug, info, warn, or error, got %q", cfg.LogLevel)
	}
	if err := validateICEURLs(cfg.STUNURLs, cfg.TURNURLs); err != nil {
		return nil, err
	}
	if len(cfg.TURNURLs) > 0 && len(cfg.TURNSecret) == 0 {
		cfg.Warnings = append(cfg.Warnings,
			"TURN_URLS is set but TURN_SECRET is empty; TURN credentials will not be issued")
	}
	if len(cfg.TURNURLs) > 0 && len(cfg.TURNSecret) > 0 && len(cfg.TURNSecret) < 16 {
		if cfg.Env == "production" {
			return nil, errors.New("TURN_SECRET must be at least 16 bytes in production")
		}
		cfg.Warnings = append(cfg.Warnings, "TURN_SECRET is short; use a long random value")
	}
	if cfg.ForceRelay && len(cfg.TURNURLs) == 0 {
		cfg.Warnings = append(cfg.Warnings,
			"TURN_FORCE_RELAY is true but TURN_URLS is empty; forcing relay will prevent connections")
	}
	cfg.SupportName = strings.TrimSpace(cfg.SupportName)
	if cfg.SupportName == "" || len(cfg.SupportName) > 40 {
		return nil, errors.New("SUPPORT_NAME must be 1-40 characters")
	}
	if cfg.DemoMode {
		cfg.Warnings = append(cfg.Warnings,
			"DEMO_MODE is enabled: public visitors can create tickets, chat, and request screen views")
	}
	if err := validateSMTP(cfg); err != nil {
		return nil, err
	}

	return cfg, nil
}

func validateSMTP(cfg *Config) error {
	if cfg.SMTPHost == "" {
		return nil
	}
	if cfg.SMTPPort < 1 || cfg.SMTPPort > 65535 {
		return fmt.Errorf("SMTP_PORT must be 1-65535, got %d", cfg.SMTPPort)
	}
	if cfg.SMTPFrom == "" {
		return errors.New("SMTP_FROM is required when SMTP_HOST is set")
	}
	if cfg.SMTPTo == "" {
		return errors.New("SMTP_TO is required when SMTP_HOST is set")
	}
	from, err := mail.ParseAddress(cfg.SMTPFrom)
	if err != nil {
		return fmt.Errorf("SMTP_FROM: %w", err)
	}
	to, err := mail.ParseAddress(cfg.SMTPTo)
	if err != nil {
		return fmt.Errorf("SMTP_TO: %w", err)
	}
	cfg.SMTPFrom = from.Address
	cfg.SMTPTo = to.Address
	if (cfg.SMTPUsername == "") != (cfg.SMTPPassword == "") {
		return errors.New("SMTP_USERNAME and SMTP_PASSWORD must both be set or both be empty")
	}
	switch cfg.SMTPTLS {
	case "auto", "starttls", "none":
	default:
		return fmt.Errorf("SMTP_TLS must be auto, starttls, or none, got %q", cfg.SMTPTLS)
	}
	if cfg.SMTPTLSInsecureSkipVerify && cfg.SMTPTLS == "none" {
		cfg.Warnings = append(cfg.Warnings,
			"SMTP_TLS_INSECURE_SKIP_VERIFY has no effect when SMTP_TLS=none")
	}
	if cfg.SMTPTLSInsecureSkipVerify {
		cfg.Warnings = append(cfg.Warnings,
			"SMTP_TLS_INSECURE_SKIP_VERIFY is enabled; STARTTLS certificates will not be verified")
	}
	return nil
}

func validateICEURLs(stunURLs, turnURLs []string) error {
	for _, raw := range stunURLs {
		if !strings.HasPrefix(raw, "stun:") {
			return fmt.Errorf("STUN_URLS entry %q must start with stun:", raw)
		}
	}
	for _, raw := range turnURLs {
		if !strings.HasPrefix(raw, "turn:") && !strings.HasPrefix(raw, "turns:") {
			return fmt.Errorf("TURN_URLS entry %q must start with turn: or turns:", raw)
		}
	}
	return nil
}

func loadSecrets(cfg *Config) error {
	session := []byte(os.Getenv("SESSION_KEY"))
	ticket := []byte(os.Getenv("TICKET_HMAC_KEY"))

	if cfg.Env == "production" {
		if len(session) < 32 {
			return errors.New("SESSION_KEY must be at least 32 bytes in production")
		}
		if len(ticket) < 32 {
			return errors.New("TICKET_HMAC_KEY must be at least 32 bytes in production")
		}
		cfg.SessionKey = session
		cfg.TicketKey = ticket
		return nil
	}

	if len(session) == 0 {
		session = randomSecret(32)
		cfg.Warnings = append(cfg.Warnings,
			"SESSION_KEY is empty; generated an ephemeral development key")
	}
	if len(ticket) == 0 {
		ticket = randomSecret(32)
		cfg.Warnings = append(cfg.Warnings,
			"TICKET_HMAC_KEY is empty; generated an ephemeral development key")
	}
	cfg.SessionKey = session
	cfg.TicketKey = ticket
	return nil
}

func randomSecret(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return b
}

// normalizeOrigin accepts only scheme, host, and an optional trailing slash.
func normalizeOrigin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("scheme must be http or https, got %q", u.Scheme)
	}
	if u.Host == "" {
		return "", errors.New("host is required")
	}
	if u.User != nil {
		return "", errors.New("userinfo is not allowed")
	}
	if u.Path != "" && u.Path != "/" {
		return "", errors.New("path must be empty or /")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("query and fragment are not allowed")
	}
	u.Path = ""
	return u.String(), nil
}

func validateRPID(rp string) error {
	if rp == "" {
		return errors.New("RP ID is empty")
	}
	if strings.ContainsAny(rp, "/:@ \t\r\n") {
		return fmt.Errorf("invalid RP ID %q", rp)
	}
	if net.ParseIP(rp) != nil {
		return fmt.Errorf("RP ID must be a domain, not an IP address: %q", rp)
	}
	if strings.HasPrefix(rp, ".") || strings.HasSuffix(rp, ".") {
		return fmt.Errorf("RP ID cannot start or end with a dot: %q", rp)
	}
	return nil
}

// validateAdminWebAuthnOrigins enforces the secure-context rule and ensures
// every admin origin has a matching RP ID.
func validateAdminWebAuthnOrigins(origins, rpIDs []string, allowInsecure bool) error {
	for _, origin := range origins {
		u, err := url.Parse(origin)
		if err != nil {
			return err
		}
		host := u.Hostname()
		if u.Scheme != "https" && !isLocalhost(host) && !allowInsecure {
			return fmt.Errorf(
				"admin origin %q is not a secure context; WebAuthn requires https:// or localhost. "+
					"Use split-horizon DNS with the public HTTPS origin, an internal certificate, "+
					"or an SSH tunnel to http://127.0.0.1. For a UI-only test with no passkey login, "+
					"set ALLOW_INSECURE_ADMIN_ORIGIN=true",
				origin)
		}
		if !matchingRPID(host, rpIDs) {
			return fmt.Errorf("admin origin %q has no matching WEBAUTHN_RP_IDS entry", origin)
		}
	}
	return nil
}

func matchingRPID(host string, rpIDs []string) bool {
	for _, rp := range rpIDs {
		if host == rp || strings.HasSuffix(host, "."+rp) {
			return true
		}
	}
	return false
}

func isLocalhost(host string) bool {
	switch strings.ToLower(host) {
	case "localhost", "127.0.0.1", "::1":
		return true
	default:
		return false
	}
}

func isInsecureNonLocal(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return u.Scheme == "http" && !isLocalhost(u.Hostname())
}

func splitList(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func validLogLevel(level string) bool {
	switch level {
	case "debug", "info", "warn", "error":
		return true
	default:
		return false
	}
}

func envBool(key string, fallback bool) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}

func envInt(key string, fallback int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	value, err := strconv.Atoi(raw)
	if err != nil {
		return fallback
	}
	return value
}
