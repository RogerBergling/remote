// Package httpapi wires the public, admin, and health HTTP surfaces.
package httpapi

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"runtime/debug"
	"sort"
	"strings"
	"time"

	"github.com/RogerBergling/remote/internal/auth"
	"github.com/RogerBergling/remote/internal/config"
	"github.com/RogerBergling/remote/internal/events"
	"github.com/RogerBergling/remote/internal/notify"
	"github.com/RogerBergling/remote/internal/store"
	"github.com/RogerBergling/remote/internal/tickets"
	"github.com/RogerBergling/remote/internal/version"
	"github.com/RogerBergling/remote/internal/view"
	"github.com/RogerBergling/remote/web"
)

// Server holds the public and admin handlers and their dependencies.
type Server struct {
	cfg      *config.Config
	logger   *slog.Logger
	store    *store.Store
	auth     *auth.Service
	tickets  *tickets.Service
	hub      *view.Hub
	events   *events.Broker
	notifier *notify.Notifier

	public http.Handler
	admin  http.Handler
	health http.Handler
}

// New builds the HTTP surfaces.
func New(cfg *config.Config, logger *slog.Logger, st *store.Store, authSvc *auth.Service, ticketSvc *tickets.Service) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	s := &Server{
		cfg:     cfg,
		logger:  logger,
		store:   st,
		auth:    authSvc,
		tickets: ticketSvc,
		hub:     view.New(st, logger),
		events:  events.New(),
		notifier: notify.New(notify.Config{
			Host:                  cfg.SMTPHost,
			Port:                  cfg.SMTPPort,
			From:                  cfg.SMTPFrom,
			To:                    cfg.SMTPTo,
			Username:              cfg.SMTPUsername,
			Password:              cfg.SMTPPassword,
			AdminURL:              cfg.PublicOrigin + "/admin",
			TLSMode:               cfg.SMTPTLS,
			TLSServerName:         cfg.SMTPTLSServerName,
			TLSInsecureSkipVerify: cfg.SMTPTLSInsecureSkipVerify,
		}, logger),
	}
	s.hub.SetOnEnd(s.publishTicket)
	s.public = s.wrap(s.publicMux(), "public", 64<<10)
	s.admin = s.wrap(s.adminMux(), "admin", 512<<10)
	s.health = s.healthHandler()
	return s
}

// PublicHandler returns the public origin handler.
func (s *Server) PublicHandler() http.Handler { return s.public }

// AdminHandler returns the admin origin handler.
func (s *Server) AdminHandler() http.Handler { return s.admin }

// HealthHandler returns the private health handler.
func (s *Server) HealthHandler() http.Handler { return s.health }

// Close stops the email worker after draining queued notifications.
func (s *Server) Close() { s.notifier.Close() }

func (s *Server) publicMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		s.servePage(w, "index.html")
	})
	mux.Handle("GET /assets/", http.StripPrefix("/assets/", http.FileServer(http.FS(web.Assets))))
	mux.HandleFunc("POST /api/tickets", s.handleCreateTicket)
	mux.HandleFunc("GET /api/tickets/me", s.handleTicketStatus)
	mux.HandleFunc("POST /api/tickets/close", s.handleTicketClose)
	mux.HandleFunc("GET /api/tickets/messages", s.handleUserMessages)
	mux.HandleFunc("POST /api/tickets/messages", s.handleUserMessageSend)
	mux.HandleFunc("GET /api/tickets/events", s.handleUserEvents)
	mux.HandleFunc("GET /api/meta", s.handleMeta)
	mux.HandleFunc("POST /api/tickets/view/join", s.handleViewJoin)
	mux.HandleFunc("GET /api/ws", s.handleUserWS)
	return mux
}

func (s *Server) adminMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin", http.StatusFound)
	})
	mux.HandleFunc("GET /admin", func(w http.ResponseWriter, r *http.Request) {
		s.servePage(w, "admin.html")
	})
	mux.HandleFunc("GET /admin/bootstrap", func(w http.ResponseWriter, r *http.Request) {
		s.servePage(w, "admin.html")
	})
	mux.HandleFunc("GET /admin/bootstrap/{$}", func(w http.ResponseWriter, r *http.Request) {
		s.servePage(w, "admin.html")
	})
	mux.HandleFunc("GET /admin/{$}", func(w http.ResponseWriter, r *http.Request) {
		s.servePage(w, "admin.html")
	})
	mux.Handle("GET /assets/", http.StripPrefix("/assets/", http.FileServer(http.FS(web.Assets))))

	mux.HandleFunc("GET /admin/api/bootstrap/status", s.handleBootstrapStatus)
	mux.HandleFunc("POST /admin/api/bootstrap/begin", s.handleBootstrapBegin)
	mux.HandleFunc("POST /admin/api/bootstrap/finish", s.handleBootstrapFinish)
	mux.HandleFunc("POST /admin/api/bootstrap/password", s.handleBootstrapPassword)
	mux.HandleFunc("POST /admin/api/login/begin", s.handleLoginBegin)
	mux.HandleFunc("POST /admin/api/login/finish", s.handleLoginFinish)
	mux.HandleFunc("POST /admin/api/login/password", s.handlePasswordLogin)

	mux.HandleFunc("GET /admin/api/session", s.withAdmin(s.handleSession))
	mux.HandleFunc("POST /admin/api/logout", s.withAdmin(s.handleLogout))
	mux.HandleFunc("POST /admin/api/email/test", s.withAdmin(s.handleEmailTest))
	mux.HandleFunc("GET /admin/api/queue", s.withAdmin(s.handleQueue))
	mux.HandleFunc("GET /admin/api/history", s.withAdmin(s.handleHistory))
	mux.HandleFunc("POST /admin/api/tickets/{id}/claim", s.withAdmin(s.handleClaim))
	mux.HandleFunc("POST /admin/api/tickets/{id}/close", s.withAdmin(s.handleClose))
	mux.HandleFunc("POST /admin/api/tickets/{id}/spam", s.withAdmin(s.handleSpam))
	mux.HandleFunc("POST /admin/api/tickets/{id}/delete", s.withAdmin(s.handleDelete))
	mux.HandleFunc("POST /admin/api/tickets/{id}/view", s.withAdmin(s.handleViewStart))
	mux.HandleFunc("GET /admin/api/tickets/{id}/messages", s.withAdmin(s.handleAdminMessages))
	mux.HandleFunc("POST /admin/api/tickets/{id}/messages", s.withAdmin(s.handleAdminMessageSend))
	mux.HandleFunc("GET /admin/api/events", s.withAdmin(s.handleAdminEvents))
	mux.HandleFunc("GET /admin/api/ws", s.handleAdminWS)
	mux.HandleFunc("GET /api/meta", s.handleMeta)
	mux.HandleFunc("GET /admin/api/passkeys", s.withAdmin(s.handlePasskeys))
	mux.HandleFunc("POST /admin/api/stepup/begin", s.withAdmin(s.handleStepUpBegin))
	mux.HandleFunc("POST /admin/api/stepup/finish", s.withAdmin(s.handleStepUpFinish))
	mux.HandleFunc("POST /admin/api/stepup/password", s.withAdmin(s.handlePasswordStepUp))
	mux.HandleFunc("POST /admin/api/password", s.withAdmin(s.handleChangePassword))
	mux.HandleFunc("POST /admin/api/passkeys/begin", s.withAdmin(s.handlePasskeyBegin))
	mux.HandleFunc("POST /admin/api/passkeys/finish", s.withAdmin(s.handlePasskeyFinish))
	return mux
}

func (s *Server) servePage(w http.ResponseWriter, name string) {
	body, err := web.FS.ReadFile(name)
	if err != nil {
		s.logger.Error("read embedded page", "page", name, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (s *Server) healthHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"status":  "ok",
			"version": version.String(),
			"phase":   "phase-2",
		})
	})
}

func (s *Server) wrap(next http.Handler, plane string, bodyLimit int64) http.Handler {
	return chain(next,
		s.recoverer,
		s.requestID,
		s.securityHeaders,
		s.accessLog(plane),
		s.bodyLimit(bodyLimit),
	)
}

type middleware func(http.Handler) http.Handler

func chain(next http.Handler, middlewares ...middleware) http.Handler {
	for i := len(middlewares) - 1; i >= 0; i-- {
		next = middlewares[i](next)
	}
	return next
}

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				s.logger.Error("panic serving request",
					"panic", v,
					"method", r.Method,
					"path", r.URL.Path,
					"stack", string(debug.Stack()),
				)
				http.Error(w, "internal server error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-ID", newRequestID())
		next.ServeHTTP(w, r)
	})
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy",
			"default-src 'self'; "+
				"script-src 'self'; "+
				"style-src 'self'; "+
				"img-src 'self' data:; "+
				"font-src 'self'; "+
				"connect-src "+s.connectSources()+"; "+
				"object-src 'none'; "+
				"base-uri 'none'; "+
				"frame-ancestors 'none'; "+
				"form-action 'self'")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy",
			"camera=(), microphone=(), geolocation=(), payment=(), usb=(), display-capture=(self)")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Robots-Tag", "noindex, nofollow")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
		h.Set("Pragma", "no-cache")
		if r.TLS != nil {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) connectSources() string {
	seen := map[string]bool{"'self'": true}
	add := func(origin string) {
		u, err := url.Parse(origin)
		if err != nil || u.Host == "" {
			return
		}
		scheme := "ws"
		if u.Scheme == "https" {
			scheme = "wss"
		}
		seen[scheme+"://"+u.Host] = true
	}
	add(s.cfg.PublicOrigin)
	for _, origin := range s.cfg.AdminOrigins {
		add(origin)
	}
	out := make([]string, 0, len(seen))
	for source := range seen {
		out = append(out, source)
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

func (s *Server) accessLog(plane string) middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			sw := &statusWriter{ResponseWriter: w}
			next.ServeHTTP(sw, r)
			status := sw.status
			if status == 0 {
				status = http.StatusOK
			}
			s.logger.Info("request",
				"plane", plane,
				"method", r.Method,
				"path", r.URL.Path,
				"status", status,
				"duration_ms", time.Since(start).Milliseconds(),
				"request_id", w.Header().Get("X-Request-ID"),
			)
		})
	}
}

func (s *Server) bodyLimit(limit int64) middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Body != nil {
				r.Body = http.MaxBytesReader(w, r.Body, limit)
			}
			next.ServeHTTP(w, r)
		})
	}
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	if w.status != 0 {
		return
	}
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func newRequestID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("fallback-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// withAdmin wraps an authenticated admin handler. State-changing methods also
// require a valid CSRF token and a configured Origin, if the browser sends one.
func (s *Server) withAdmin(next func(http.ResponseWriter, *http.Request, *auth.Session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw := s.readCookie(r, "remote_admin")
		sess, err := s.auth.LoadSession(raw, s.ipHash(r), s.uaHash(r))
		if err != nil {
			s.clearSessionCookie(w, r)
			writeError(w, http.StatusUnauthorized, "unauthorized", "Sign in with a passkey.")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if !s.checkOrigin(r, s.cfg.AdminOrigins) {
				s.writeOriginError(w, r)
				return
			}
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(sess.CSRFToken)) != 1 {
				writeError(w, http.StatusForbidden, "bad_csrf", "Missing or invalid CSRF token.")
				return
			}
		}
		next(w, r, sess)
	}
}

func (s *Server) checkOrigin(r *http.Request, allowed []string) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	for _, candidate := range allowed {
		if origin == candidate {
			return true
		}
	}
	s.logger.Warn("origin rejected",
		"origin", origin,
		"path", r.URL.Path,
		"allowed", allowed,
	)
	return false
}

func (s *Server) writeOriginError(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	writeError(w, http.StatusForbidden, "bad_origin",
		fmt.Sprintf("Request origin %q is not allowed. Use the exact browser origin in ADMIN_ORIGINS or PUBLIC_ORIGIN, including scheme, host, and port.", origin))
}

func (s *Server) isAdminOrigin(origin string) bool {
	for _, candidate := range s.cfg.AdminOrigins {
		if origin == candidate {
			return true
		}
	}
	return false
}

// requestIsHTTPS reports whether the browser request used HTTPS. The same
// listener can serve both an HTTPS origin through a proxy and a plain-HTTP
// internal admin origin, so the cookie's Secure flag and name must be decided
// per request rather than from the first configured origin.
func (s *Server) requestIsHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		if u, err := url.Parse(origin); err == nil && u.Scheme == "https" {
			return true
		}
	}
	peer := net.ParseIP(remoteIP(r))
	if peer != nil && (peer.IsLoopback() || peer.IsPrivate()) {
		proto := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])
		if strings.EqualFold(proto, "https") {
			return true
		}
	}
	return false
}

func (s *Server) cookieNames(base string, secure bool) (string, string) {
	if secure {
		return "__Secure-" + base, base
	}
	return base, "__Secure-" + base
}

func (s *Server) readCookie(r *http.Request, base string) string {
	primary, legacy := s.cookieNames(base, s.requestIsHTTPS(r))
	for _, name := range []string{primary, legacy} {
		if cookie, err := r.Cookie(name); err == nil && cookie.Value != "" {
			return cookie.Value
		}
	}
	return ""
}

func (s *Server) setManagedCookie(w http.ResponseWriter, r *http.Request, base, value, path string, maxAge int) {
	secure := s.requestIsHTTPS(r)
	name, alternate := s.cookieNames(base, secure)
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     path,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
	// Remove a cookie written by the other scheme so a stale value cannot
	// shadow the one just set. A Secure deletion is ignored on plain HTTP,
	// which is fine because the browser will not send that cookie there.
	http.SetCookie(w, &http.Cookie{
		Name:     alternate,
		Value:    "",
		Path:     path,
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   strings.HasPrefix(alternate, "__Secure-") || secure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearManagedCookie(w http.ResponseWriter, r *http.Request, base, path string) {
	secure := s.requestIsHTTPS(r)
	for _, name := range []string{base, "__Secure-" + base} {
		http.SetCookie(w, &http.Cookie{
			Name:     name,
			Value:    "",
			Path:     path,
			MaxAge:   -1,
			HttpOnly: true,
			Secure:   strings.HasPrefix(name, "__Secure-") || secure,
			SameSite: http.SameSiteLaxMode,
		})
	}
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, raw string) {
	s.setManagedCookie(w, r, "remote_admin", raw, "/admin", int((12 * time.Hour).Seconds()))
}

func (s *Server) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	s.clearManagedCookie(w, r, "remote_admin", "/admin")
}

func (s *Server) setChallengeCookie(w http.ResponseWriter, r *http.Request, raw string) {
	s.setManagedCookie(w, r, "remote_chal", raw, "/admin", 300)
}

func (s *Server) clearChallengeCookie(w http.ResponseWriter, r *http.Request) {
	s.clearManagedCookie(w, r, "remote_chal", "/admin")
}

func (s *Server) setTicketCookie(w http.ResponseWriter, r *http.Request, raw string) {
	// A session cookie: closing the browser discards the ticket. The admin
	// history is the durable record, not the user's browser.
	s.setManagedCookie(w, r, "remote_ticket", raw, "/", 0)
}

func (s *Server) clearTicketCookie(w http.ResponseWriter, r *http.Request) {
	s.clearManagedCookie(w, r, "remote_ticket", "/")
}

func (s *Server) clientIP(r *http.Request) string {
	ip := remoteIP(r)
	peer := net.ParseIP(ip)
	if peer != nil && !peer.IsLoopback() && !peer.IsPrivate() {
		return ip
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		first := strings.TrimSpace(strings.Split(xff, ",")[0])
		if host, _, err := net.SplitHostPort(first); err == nil {
			first = host
		}
		if net.ParseIP(first) != nil {
			return first
		}
	}
	if realIP := strings.TrimSpace(r.Header.Get("X-Real-IP")); net.ParseIP(realIP) != nil {
		return realIP
	}
	return ip
}

func (s *Server) ipHash(r *http.Request) string {
	return s.hashValue(s.clientIP(r))
}

func (s *Server) uaHash(r *http.Request) string {
	return s.hashValue(r.UserAgent())
}

func (s *Server) hashValue(v string) string {
	mac := hmac.New(sha256.New, s.cfg.SessionKey)
	_, _ = mac.Write([]byte(v))
	return hex.EncodeToString(mac.Sum(nil))
}

func remoteIP(r *http.Request) string {
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]string{"error": code, "message": message})
}

func readJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		return errors.New("content type must be application/json")
	}
	dec := json.NewDecoder(r.Body)
	return dec.Decode(dst)
}
