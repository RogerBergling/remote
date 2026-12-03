package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/RogerBergling/remote/internal/auth"
	"github.com/RogerBergling/remote/internal/config"
	"github.com/RogerBergling/remote/internal/httpapi"
	"github.com/RogerBergling/remote/internal/store"
	"github.com/RogerBergling/remote/internal/tickets"
	"github.com/RogerBergling/remote/internal/version"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "remote: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	envFile := os.Getenv("ENV_FILE")
	if envFile == "" {
		envFile = ".env"
	}
	if err := config.LoadDotEnv(envFile); err != nil {
		return err
	}

	cfg, err := config.Load()
	if err != nil {
		return err
	}

	logger := newLogger(cfg.LogLevel)
	logger.Info("starting remote",
		"version", version.String(),
		"env", cfg.Env,
	)
	for _, warning := range cfg.Warnings {
		logger.Warn(warning)
	}
	logger.Info("origins",
		"public", cfg.PublicOrigin,
		"admin", cfg.AdminOrigins,
		"webauthn_rp_ids", cfg.WebAuthnRPIDs,
	)

	st, err := store.Open(cfg.DatabasePath)
	if err != nil {
		return err
	}
	defer st.Close()

	authSvc, err := auth.New(st, cfg, logger)
	if err != nil {
		return err
	}
	ticketSvc := tickets.New(st, logger, cfg.TicketKey)

	hasAdmin, err := st.HasAdmin()
	if err != nil {
		return err
	}
	logger.Info("database ready",
		"path", cfg.DatabasePath,
		"admin_configured", hasAdmin,
	)
	if !hasAdmin {
		logger.Warn("database has no admin; if this is a restart, verify the support-data volume is mounted")
		token := randomToken()
		expires := time.Now().UTC().Add(24 * time.Hour)
		if err := st.EnsureBootstrapToken(token, expires); err != nil {
			return err
		}
		for _, origin := range cfg.AdminOrigins {
			logger.Warn("bootstrap required: open this single-use URL, then set the admin password",
				"url", origin+"/admin/bootstrap?token="+token,
				"expires", expires.Format(time.RFC3339),
			)
		}
	}

	api := httpapi.New(cfg, logger, st, authSvc, ticketSvc)
	defer api.Close()

	servers := []*http.Server{
		{
			Addr:              cfg.ListenPublic,
			Handler:           api.PublicHandler(),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			// WebSocket signaling requires no server write deadline.
			WriteTimeout:   0,
			IdleTimeout:    60 * time.Second,
			MaxHeaderBytes: 1 << 20,
			ErrorLog:       slog.NewLogLogger(logger.Handler(), slog.LevelError),
		},
		{
			Addr:              cfg.ListenAdmin,
			Handler:           api.AdminHandler(),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      0,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    1 << 20,
			ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelError),
		},
		{
			Addr:              cfg.ListenHealth,
			Handler:           api.HealthHandler(),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       30 * time.Second,
			MaxHeaderBytes:    16 << 10,
			ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelError),
		},
	}

	errCh := make(chan error, len(servers))
	for _, srv := range servers {
		srv := srv
		go func() {
			logger.Info("listening", "addr", srv.Addr)
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("listen %s: %w", srv.Addr, err)
			}
		}()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		logger.Info("shutdown signal received")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var shutdownErrors []error
	for _, srv := range servers {
		if err := srv.Shutdown(shutdownCtx); err != nil {
			shutdownErrors = append(shutdownErrors, fmt.Errorf("shutdown %s: %w", srv.Addr, err))
		}
	}
	return errors.Join(shutdownErrors...)
}

func newLogger(level string) *slog.Logger {
	var lvl slog.Level
	switch level {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: lvl}))
}

func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
