package httpapi

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/RogerBergling/remote/internal/auth"
	"github.com/RogerBergling/remote/internal/config"
	"github.com/RogerBergling/remote/internal/store"
	"github.com/RogerBergling/remote/internal/tickets"
)

func testConfig() *config.Config {
	return &config.Config{
		Env:           "development",
		PublicOrigin:  "http://localhost:8080",
		AdminOrigins:  []string{"http://localhost:8081"},
		WebAuthnRPIDs: []string{"localhost"},
		RPDisplayName: "Remote Test",
		ListenPublic:  "127.0.0.1:18080",
		ListenAdmin:   "127.0.0.1:18081",
		ListenHealth:  "127.0.0.1:18082",
		DatabasePath:  "test.db",
		SessionKey:    bytes.Repeat([]byte{1}, 32),
		TicketKey:     bytes.Repeat([]byte{2}, 32),
		LogLevel:      "error",
	}
}

func newTestServer(t *testing.T) *Server {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	st, err := store.Open(filepath.Join(t.TempDir(), "remote.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	cfg := testConfig()
	authSvc, err := auth.New(st, cfg, logger)
	if err != nil {
		t.Fatalf("auth: %v", err)
	}
	return New(cfg, logger, st, authSvc, tickets.New(st, logger, cfg.TicketKey))
}

func request(t *testing.T, handler http.Handler, method, target string, body []byte, contentType string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, bytes.NewReader(body))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestPublicRoot(t *testing.T) {
	s := newTestServer(t)
	rec := request(t, s.PublicHandler(), http.MethodGet, "http://localhost:8080/", nil, "")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Remote support for humans") {
		t.Fatalf("public page content missing: %s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "Support queue") {
		t.Fatal("public page leaked admin content")
	}
}

func TestAdminPage(t *testing.T) {
	s := newTestServer(t)
	rec := request(t, s.AdminHandler(), http.MethodGet, "http://localhost:8081/admin", nil, "")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Admin") {
		t.Fatalf("admin page content missing: %s", rec.Body.String())
	}
}

func TestAdminRootRedirects(t *testing.T) {
	s := newTestServer(t)
	rec := request(t, s.AdminHandler(), http.MethodGet, "http://localhost:8081/", nil, "")

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	if got := rec.Header().Get("Location"); got != "/admin" {
		t.Fatalf("Location = %q", got)
	}
}

func TestPublicListenerHasNoAdminRoute(t *testing.T) {
	s := newTestServer(t)
	rec := request(t, s.PublicHandler(), http.MethodGet, "http://localhost:8080/admin", nil, "")

	if rec.Code != http.StatusNotFound {
		t.Fatalf("public /admin status = %d, want 404", rec.Code)
	}
}

func TestPublicTicketCreation(t *testing.T) {
	s := newTestServer(t)
	body := []byte(`{"display_name":"Alice","issue":"The printer is on fire"}`)
	rec := request(t, s.PublicHandler(), http.MethodPost, "http://localhost:8080/api/tickets", body, "application/json")

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"reference":"R-`) {
		t.Fatalf("body = %s", rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	var ticketCookie *http.Cookie
	for _, c := range cookies {
		if c.Name == "remote_ticket" && c.Value != "" {
			ticketCookie = c
		}
	}
	if ticketCookie == nil {
		t.Fatalf("ticket cookie missing: %#v", cookies)
	}

	req := httptest.NewRequest(http.MethodGet, "http://localhost:8080/api/tickets/me", nil)
	req.AddCookie(ticketCookie)
	statusRec := httptest.NewRecorder()
	s.PublicHandler().ServeHTTP(statusRec, req)
	if statusRec.Code != http.StatusOK {
		t.Fatalf("ticket status = %d, body = %s", statusRec.Code, statusRec.Body.String())
	}
	if !strings.Contains(statusRec.Body.String(), `"status":"waiting"`) {
		t.Fatalf("body = %s", statusRec.Body.String())
	}

	messageBody := []byte(`{"body":"Hello from the ticket"}`)
	msgReq := httptest.NewRequest(http.MethodPost, "http://localhost:8080/api/tickets/messages", bytes.NewReader(messageBody))
	msgReq.Header.Set("Content-Type", "application/json")
	msgReq.AddCookie(ticketCookie)
	msgRec := httptest.NewRecorder()
	s.PublicHandler().ServeHTTP(msgRec, msgReq)
	if msgRec.Code != http.StatusCreated {
		t.Fatalf("message status = %d, body = %s", msgRec.Code, msgRec.Body.String())
	}
	if !strings.Contains(msgRec.Body.String(), `"sender":"user"`) {
		t.Fatalf("message body = %s", msgRec.Body.String())
	}

	listReq := httptest.NewRequest(http.MethodGet, "http://localhost:8080/api/tickets/messages", nil)
	listReq.AddCookie(ticketCookie)
	listRec := httptest.NewRecorder()
	s.PublicHandler().ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), "Hello from the ticket") {
		t.Fatalf("messages status = %d, body = %s", listRec.Code, listRec.Body.String())
	}
}

func TestPublicTicketStatusWithoutCookie(t *testing.T) {
	s := newTestServer(t)
	rec := request(t, s.PublicHandler(), http.MethodGet, "http://localhost:8080/api/tickets/me", nil, "")

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
}

func TestAdminQueueRequiresAuth(t *testing.T) {
	s := newTestServer(t)
	rec := request(t, s.AdminHandler(), http.MethodGet, "http://localhost:8081/admin/api/queue", nil, "")

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

func TestAdminMessagesRequireAuth(t *testing.T) {
	s := newTestServer(t)
	rec := request(t, s.AdminHandler(), http.MethodGet, "http://localhost:8081/admin/api/tickets/abc/messages", nil, "")

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

func TestMetaDemo(t *testing.T) {
	s := newTestServer(t)
	s.cfg.DemoMode = true
	s.cfg.SupportName = "Roger"

	rec := request(t, s.PublicHandler(), http.MethodGet, "http://localhost:8080/api/meta", nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"demo":true`) {
		t.Fatalf("body = %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"support_name":"Roger"`) {
		t.Fatalf("body = %s", rec.Body.String())
	}
}

func TestBootstrapPasswordAndLogin(t *testing.T) {
	s := newTestServer(t)
	token := "test-bootstrap-token"
	if err := s.store.EnsureBootstrapToken(token, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("bootstrap token: %v", err)
	}

	body := []byte(`{"token":"test-bootstrap-token","username":"roger","display_name":"Roger","password":"a-long-test-password"}`)
	rec := request(t, s.AdminHandler(), http.MethodPost, "http://localhost:8081/admin/api/bootstrap/password", body, "application/json")
	if rec.Code != http.StatusOK {
		t.Fatalf("bootstrap status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var sessionCookie *http.Cookie
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == "remote_admin" {
			sessionCookie = cookie
		}
	}
	if sessionCookie == nil {
		t.Fatal("session cookie missing")
	}

	sessionReq := httptest.NewRequest(http.MethodGet, "http://localhost:8081/admin/api/session", nil)
	sessionReq.AddCookie(sessionCookie)
	sessionRec := httptest.NewRecorder()
	s.AdminHandler().ServeHTTP(sessionRec, sessionReq)
	if sessionRec.Code != http.StatusOK {
		t.Fatalf("session status = %d", sessionRec.Code)
	}
	if !strings.Contains(sessionRec.Body.String(), `"has_password":true`) {
		t.Fatalf("session body = %s", sessionRec.Body.String())
	}
	if !strings.Contains(sessionRec.Body.String(), `"passkey_count":0`) {
		t.Fatalf("session body = %s", sessionRec.Body.String())
	}

	loginBody := []byte(`{"username":"roger","password":"a-long-test-password"}`)
	loginRec := request(t, s.AdminHandler(), http.MethodPost, "http://localhost:8081/admin/api/login/password", loginBody, "application/json")
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login status = %d, body = %s", loginRec.Code, loginRec.Body.String())
	}

	wrongBody := []byte(`{"username":"roger","password":"wrong-password"}`)
	wrongRec := request(t, s.AdminHandler(), http.MethodPost, "http://localhost:8081/admin/api/login/password", wrongBody, "application/json")
	if wrongRec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password status = %d, want 401", wrongRec.Code)
	}
}

func TestBootstrapPasswordPolicy(t *testing.T) {
	s := newTestServer(t)
	token := "test-bootstrap-token"
	if err := s.store.EnsureBootstrapToken(token, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("bootstrap token: %v", err)
	}
	body := []byte(`{"token":"test-bootstrap-token","username":"roger","display_name":"Roger","password":"short"}`)
	rec := request(t, s.AdminHandler(), http.MethodPost, "http://localhost:8081/admin/api/bootstrap/password", body, "application/json")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body = %s", rec.Code, rec.Body.String())
	}
}

func TestViewEndpointsRequireAuth(t *testing.T) {
	s := newTestServer(t)

	rec := request(t, s.AdminHandler(), http.MethodPost, "http://localhost:8081/admin/api/tickets/abc/view", []byte("{}"), "application/json")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("admin view status = %d, want 401", rec.Code)
	}

	rec = request(t, s.PublicHandler(), http.MethodPost, "http://localhost:8080/api/tickets/view/join", []byte("{}"), "application/json")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("user view join status = %d, want 404", rec.Code)
	}

	rec = request(t, s.PublicHandler(), http.MethodGet, "http://localhost:8080/api/ws", nil, "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("user ws status = %d, want 401", rec.Code)
	}

	rec = request(t, s.AdminHandler(), http.MethodGet, "http://localhost:8081/admin/api/ws", nil, "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("admin ws status = %d, want 401", rec.Code)
	}
}

func TestViewSessionStartRequiresStepUp(t *testing.T) {
	s := newTestServer(t)
	now := time.Now().UTC()

	userID := bytes.Repeat([]byte{9}, 32)
	admin := store.Admin{
		ID:          hex.EncodeToString(userID),
		Username:    "roger",
		DisplayName: "Roger",
		CreatedAt:   now,
	}
	credID := []byte{1, 2, 3, 4}
	if err := s.store.CreateAdminWithCredential(admin, store.CredentialRecord{
		ID:         base64.RawURLEncoding.EncodeToString(credID),
		UserID:     admin.ID,
		Label:      "test",
		Credential: webauthn.Credential{ID: credID},
		CreatedAt:  now,
		LastUsedAt: now,
	}); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	sess, err := s.auth.NewSession(&auth.User{ID: userID, Username: "roger", DisplayName: "Roger"}, "ip", "ua")
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	ticket, secret, err := s.tickets.Create("Alice", "Screen looks wrong", "ip")
	if err != nil {
		t.Fatalf("create ticket: %v", err)
	}
	if err := s.tickets.Claim(ticket.ID, admin.ID); err != nil {
		t.Fatalf("claim: %v", err)
	}

	viewURL := "http://localhost:8081/admin/api/tickets/" + ticket.ID + "/view"
	req := httptest.NewRequest(http.MethodPost, viewURL, strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", sess.CSRFToken)
	req.AddCookie(&http.Cookie{Name: "remote_admin", Value: sess.RawToken})
	rec := httptest.NewRecorder()
	s.AdminHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "step_up_required") {
		t.Fatalf("without step-up: %d %s", rec.Code, rec.Body.String())
	}

	if err := s.store.SetStepUp(sess.Data.IDHash, now); err != nil {
		t.Fatalf("set step-up: %v", err)
	}
	req = httptest.NewRequest(http.MethodPost, viewURL, strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", sess.CSRFToken)
	req.AddCookie(&http.Cookie{Name: "remote_admin", Value: sess.RawToken})
	rec = httptest.NewRecorder()
	s.AdminHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("with step-up: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"session_id"`) {
		t.Fatalf("view response = %s", rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "http://localhost:8080/api/tickets/view/join", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: "remote_ticket", Value: secret})
	rec = httptest.NewRecorder()
	s.PublicHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("user view join: %d %s", rec.Code, rec.Body.String())
	}
}

func TestBootstrapStatus(t *testing.T) {
	s := newTestServer(t)
	rec := request(t, s.AdminHandler(), http.MethodGet, "http://localhost:8081/admin/api/bootstrap/status", nil, "")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"needs_bootstrap":true`) {
		t.Fatalf("body = %s", rec.Body.String())
	}
}

func TestLoginUnknownUser(t *testing.T) {
	s := newTestServer(t)
	body := []byte(`{"username":"nobody"}`)
	rec := request(t, s.AdminHandler(), http.MethodPost, "http://localhost:8081/admin/api/login/begin", body, "application/json")

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

func TestSecurityHeaders(t *testing.T) {
	s := newTestServer(t)
	rec := request(t, s.PublicHandler(), http.MethodGet, "http://localhost:8080/", nil, "")

	checks := map[string]string{
		"Content-Security-Policy":    "default-src 'self'",
		"Referrer-Policy":            "no-referrer",
		"X-Content-Type-Options":     "nosniff",
		"X-Frame-Options":            "DENY",
		"X-Robots-Tag":               "noindex",
		"Cross-Origin-Opener-Policy": "same-origin",
		"Permissions-Policy":         "display-capture=(self)",
	}
	for header, want := range checks {
		got := rec.Header().Get(header)
		if !strings.Contains(got, want) {
			t.Errorf("%s = %q, want to contain %q", header, got, want)
		}
	}
	if rec.Header().Get("X-Request-ID") == "" {
		t.Error("X-Request-ID is empty")
	}
}

func TestAssetServing(t *testing.T) {
	s := newTestServer(t)
	rec := request(t, s.PublicHandler(), http.MethodGet, "http://localhost:8080/assets/app.css", nil, "")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/css") {
		t.Fatalf("Content-Type = %q", ct)
	}
}

func TestHealthEndpoint(t *testing.T) {
	s := newTestServer(t)
	rec := request(t, s.HealthHandler(), http.MethodGet, "http://127.0.0.1:8082/healthz", nil, "")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"status":"ok"`) {
		t.Fatalf("body = %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"phase":"phase-2"`) {
		t.Fatalf("body = %s", rec.Body.String())
	}
}

func TestAdminMethodNotAllowed(t *testing.T) {
	s := newTestServer(t)
	rec := request(t, s.AdminHandler(), http.MethodPut, "http://localhost:8081/admin", nil, "")

	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", rec.Code)
	}
}
