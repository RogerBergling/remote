package config

import (
	"strings"
	"testing"
)

func baseEnv(t *testing.T) {
	t.Helper()
	t.Setenv("APP_ENV", "development")
	t.Setenv("PUBLIC_ORIGIN", "http://localhost:8080")
	t.Setenv("ADMIN_ORIGINS", "http://localhost:8081")
	t.Setenv("WEBAUTHN_RP_IDS", "localhost")
	t.Setenv("LISTEN_PUBLIC", "127.0.0.1:18080")
	t.Setenv("LISTEN_ADMIN", "127.0.0.1:18081")
	t.Setenv("LISTEN_HEALTH", "127.0.0.1:18082")
	t.Setenv("DATABASE_PATH", t.TempDir()+"/remote.db")
	t.Setenv("SESSION_KEY", "")
	t.Setenv("TICKET_HMAC_KEY", "")
	t.Setenv("LOG_LEVEL", "error")
}

func TestLoadDevelopmentDefaults(t *testing.T) {
	baseEnv(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.PublicOrigin != "http://localhost:8080" {
		t.Fatalf("public origin = %q", cfg.PublicOrigin)
	}
	if len(cfg.AdminOrigins) != 1 || cfg.AdminOrigins[0] != "http://localhost:8081" {
		t.Fatalf("admin origins = %#v", cfg.AdminOrigins)
	}
	if len(cfg.SessionKey) != 32 || len(cfg.TicketKey) != 32 {
		t.Fatalf("expected generated 32-byte secrets, got %d and %d", len(cfg.SessionKey), len(cfg.TicketKey))
	}
	if len(cfg.Warnings) < 2 {
		t.Fatalf("expected warnings about generated keys, got %#v", cfg.Warnings)
	}
}

func TestLoadNormalizesOrigins(t *testing.T) {
	baseEnv(t)
	t.Setenv("PUBLIC_ORIGIN", "https://remote.bergling.net/")
	t.Setenv("ADMIN_ORIGINS", "https://admin.bergling.net/, https://remote.bergling.internal/")
	t.Setenv("WEBAUTHN_RP_IDS", "admin.bergling.net,remote.bergling.internal")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.PublicOrigin != "https://remote.bergling.net" {
		t.Fatalf("public origin = %q", cfg.PublicOrigin)
	}
	if cfg.AdminOrigins[0] != "https://admin.bergling.net" {
		t.Fatalf("admin origin = %q", cfg.AdminOrigins[0])
	}
	if cfg.AdminOrigins[1] != "https://remote.bergling.internal" {
		t.Fatalf("internal admin origin = %q", cfg.AdminOrigins[1])
	}
}

func TestLoadAllowsInternalAdminHTTPS(t *testing.T) {
	baseEnv(t)
	t.Setenv("PUBLIC_ORIGIN", "https://remote.bergling.net")
	t.Setenv("ADMIN_ORIGINS", "https://remote.bergling.internal")
	t.Setenv("WEBAUTHN_RP_IDS", "remote.bergling.internal")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.AdminOrigins[0] != "https://remote.bergling.internal" {
		t.Fatalf("admin origin = %q", cfg.AdminOrigins[0])
	}
}

func TestLoadRejectsPlainHTTPAdminOrigin(t *testing.T) {
	baseEnv(t)
	t.Setenv("ADMIN_ORIGINS", "http://remote.bergling.internal")
	t.Setenv("WEBAUTHN_RP_IDS", "remote.bergling.internal")

	_, err := Load()
	if err == nil {
		t.Fatal("expected an error for a non-localhost plain HTTP admin origin")
	}
	if !strings.Contains(err.Error(), "not a secure context") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestLoadAllowsInsecureAdminOriginWithFlag(t *testing.T) {
	baseEnv(t)
	t.Setenv("ADMIN_ORIGINS", "http://webbergling.internal:8022")
	t.Setenv("WEBAUTHN_RP_IDS", "webbergling.internal")
	t.Setenv("ALLOW_INSECURE_ADMIN_ORIGIN", "true")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.AdminOrigins[0] != "http://webbergling.internal:8022" {
		t.Fatalf("admin origin = %q", cfg.AdminOrigins[0])
	}
	found := false
	for _, warning := range cfg.Warnings {
		if strings.Contains(warning, "WebAuthn/passkeys will NOT work") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected insecure-origin warning, got %#v", cfg.Warnings)
	}
}

func TestLoadAllowsLocalhostHTTP(t *testing.T) {
	baseEnv(t)
	if _, err := Load(); err != nil {
		t.Fatalf("localhost HTTP must be allowed for development: %v", err)
	}
}

func TestLoadSMTPTLSModes(t *testing.T) {
	baseEnv(t)
	t.Setenv("SMTP_HOST", "mail.example.net")
	t.Setenv("SMTP_FROM", "remote@example.net")
	t.Setenv("SMTP_TO", "admin@example.net")
	t.Setenv("SMTP_TLS", "starttls")
	t.Setenv("SMTP_TLS_INSECURE_SKIP_VERIFY", "true")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.SMTPTLS != "starttls" || !cfg.SMTPTLSInsecureSkipVerify {
		t.Fatalf("smtp tls = %q, insecure = %v", cfg.SMTPTLS, cfg.SMTPTLSInsecureSkipVerify)
	}
	found := false
	for _, warning := range cfg.Warnings {
		if strings.Contains(warning, "will not be verified") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected an insecure TLS warning, got %#v", cfg.Warnings)
	}

	t.Setenv("SMTP_TLS", "bogus")
	if _, err := Load(); err == nil {
		t.Fatal("expected an error for an invalid SMTP_TLS mode")
	}
}

func TestLoadRejectsMissingRPID(t *testing.T) {
	baseEnv(t)
	t.Setenv("ADMIN_ORIGINS", "https://admin.bergling.net")
	t.Setenv("WEBAUTHN_RP_IDS", "remote.bergling.net")

	_, err := Load()
	if err == nil {
		t.Fatal("expected an error for an admin origin without a matching RP ID")
	}
	if !strings.Contains(err.Error(), "no matching WEBAUTHN_RP_IDS") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestLoadRejectsIPAsRPID(t *testing.T) {
	baseEnv(t)
	t.Setenv("WEBAUTHN_RP_IDS", "127.0.0.1")

	_, err := Load()
	if err == nil {
		t.Fatal("expected an error for an IP RP ID")
	}
	if !strings.Contains(err.Error(), "not an IP address") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestLoadProductionRequiresSecrets(t *testing.T) {
	baseEnv(t)
	t.Setenv("APP_ENV", "production")

	if _, err := Load(); err == nil {
		t.Fatal("expected production to reject empty secrets")
	}

	t.Setenv("SESSION_KEY", strings.Repeat("a", 32))
	t.Setenv("TICKET_HMAC_KEY", strings.Repeat("b", 32))
	if _, err := Load(); err != nil {
		t.Fatalf("production with distinct 32-byte keys: %v", err)
	}
}

func TestLoadRejectsIdenticalSecrets(t *testing.T) {
	baseEnv(t)
	key := strings.Repeat("a", 32)
	t.Setenv("SESSION_KEY", key)
	t.Setenv("TICKET_HMAC_KEY", key)

	_, err := Load()
	if err == nil {
		t.Fatal("expected identical keys to be rejected")
	}
	if !strings.Contains(err.Error(), "must differ") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestLoadRejectsDuplicateListenAddresses(t *testing.T) {
	baseEnv(t)
	t.Setenv("LISTEN_ADMIN", "127.0.0.1:18080")

	_, err := Load()
	if err == nil {
		t.Fatal("expected duplicate listen addresses to be rejected")
	}
}

func TestLoadSMTPConfig(t *testing.T) {
	baseEnv(t)
	t.Setenv("SMTP_HOST", "mail.example.net")
	t.Setenv("SMTP_PORT", "25")
	t.Setenv("SMTP_FROM", "Remote <remote@example.net>")
	t.Setenv("SMTP_TO", "admin@example.net")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.SMTPHost != "mail.example.net" || cfg.SMTPPort != 25 {
		t.Fatalf("SMTP host/port = %q/%d", cfg.SMTPHost, cfg.SMTPPort)
	}
	if cfg.SMTPFrom != "remote@example.net" || cfg.SMTPTo != "admin@example.net" {
		t.Fatalf("SMTP from/to = %q/%q", cfg.SMTPFrom, cfg.SMTPTo)
	}
}

func TestLoadRejectsIncompleteSMTP(t *testing.T) {
	baseEnv(t)
	t.Setenv("SMTP_HOST", "mail.example.net")
	t.Setenv("SMTP_FROM", "remote@example.net")
	// SMTP_TO intentionally missing.

	if _, err := Load(); err == nil {
		t.Fatal("expected SMTP_TO to be required")
	}
}

func TestLoadRejectsHalfSMTPAuth(t *testing.T) {
	baseEnv(t)
	t.Setenv("SMTP_HOST", "mail.example.net")
	t.Setenv("SMTP_FROM", "remote@example.net")
	t.Setenv("SMTP_TO", "admin@example.net")
	t.Setenv("SMTP_USERNAME", "user")

	if _, err := Load(); err == nil {
		t.Fatal("expected half-configured SMTP auth to be rejected")
	}
}

func TestLoadTURNConfig(t *testing.T) {
	baseEnv(t)
	t.Setenv("STUN_URLS", "stun:turn.example.net:3478")
	t.Setenv("TURN_URLS", "turns:turn.example.net:443?transport=tcp")
	t.Setenv("TURN_SECRET", "shared-secret")
	t.Setenv("TURN_FORCE_RELAY", "true")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.STUNURLs) != 1 || len(cfg.TURNURLs) != 1 {
		t.Fatalf("STUN=%#v TURN=%#v", cfg.STUNURLs, cfg.TURNURLs)
	}
	if cfg.TURNSecret != "shared-secret" || !cfg.ForceRelay {
		t.Fatalf("TURN secret/relay = %q/%v", cfg.TURNSecret, cfg.ForceRelay)
	}
}

func TestLoadRejectsBadICEURL(t *testing.T) {
	baseEnv(t)
	t.Setenv("TURN_URLS", "https://turn.example.net")

	_, err := Load()
	if err == nil {
		t.Fatal("expected an invalid TURN URL to be rejected")
	}
}
