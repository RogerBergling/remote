package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/RogerBergling/remote/internal/auth"
	"github.com/RogerBergling/remote/internal/config"
	"github.com/RogerBergling/remote/internal/store"
	"github.com/RogerBergling/remote/internal/tickets"
	"github.com/RogerBergling/remote/internal/view"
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
	if ticketCookie.MaxAge != 0 || !ticketCookie.Expires.IsZero() {
		t.Fatalf("ticket cookie must be session-only: %#v", ticketCookie)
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

func TestClosedTicketReturnsUserToFreshForm(t *testing.T) {
	s := newTestServer(t)
	ticket, secret, err := s.tickets.Create("Alice", "Close me", "ip")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	cookie := &http.Cookie{Name: "remote_ticket", Value: secret}

	req := httptest.NewRequest(http.MethodGet, "http://localhost:8080/api/tickets/me", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	s.PublicHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("open ticket status = %d", rec.Code)
	}

	if err := s.tickets.Close(ticket.ID, "admin", "admin-id"); err != nil {
		t.Fatalf("close: %v", err)
	}
	req = httptest.NewRequest(http.MethodGet, "http://localhost:8080/api/tickets/me", nil)
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	s.PublicHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("closed ticket status = %d %s", rec.Code, rec.Body.String())
	}
	cleared := false
	for _, c := range rec.Result().Cookies() {
		if c.Name == "remote_ticket" && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Fatal("closed ticket did not clear the ticket cookie")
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

func TestAdminLoginCookieUsesRequestScheme(t *testing.T) {
	s := newTestServer(t)
	s.cfg.AdminOrigins = []string{
		"https://support.og.bergling.net",
		"http://web.bergling.internal:8022",
	}

	now := time.Now().UTC()
	hash, err := auth.HashPassword("mixed-origin-password")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	admin := store.Admin{
		ID:           hex.EncodeToString(bytes.Repeat([]byte{6}, 32)),
		Username:     "roger",
		DisplayName:  "Roger",
		PasswordHash: hash,
		CreatedAt:    now,
	}
	if err := s.store.CreateAdminWithPassword(admin); err != nil {
		t.Fatalf("create admin: %v", err)
	}

	login := func(origin string) *http.Cookie {
		t.Helper()
		body := []byte(`{"username":"roger","password":"mixed-origin-password"}`)
		req := httptest.NewRequest(http.MethodPost, origin+"/admin/api/login/password", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		s.AdminHandler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("login from %s: %d %s", origin, rec.Code, rec.Body.String())
		}
		for _, cookie := range rec.Result().Cookies() {
			if cookie.Value != "" && (cookie.Name == "remote_admin" || cookie.Name == "__Secure-remote_admin") {
				return cookie
			}
		}
		t.Fatalf("login from %s did not set a session cookie", origin)
		return nil
	}

	httpCookie := login("http://web.bergling.internal:8022")
	if httpCookie.Name != "remote_admin" || httpCookie.Secure {
		t.Fatalf("HTTP admin cookie = %#v", httpCookie)
	}
	req := httptest.NewRequest(http.MethodGet, "http://web.bergling.internal:8022/admin/api/session", nil)
	req.AddCookie(httpCookie)
	rec := httptest.NewRecorder()
	s.AdminHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("HTTP session: %d %s", rec.Code, rec.Body.String())
	}

	httpsCookie := login("https://support.og.bergling.net")
	if httpsCookie.Name != "__Secure-remote_admin" || !httpsCookie.Secure {
		t.Fatalf("HTTPS admin cookie = %#v", httpsCookie)
	}
	req = httptest.NewRequest(http.MethodGet, "https://support.og.bergling.net/admin/api/session", nil)
	req.AddCookie(httpsCookie)
	rec = httptest.NewRecorder()
	s.AdminHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("HTTPS session: %d %s", rec.Code, rec.Body.String())
	}
}

func TestAdminHistoryAndClientInfo(t *testing.T) {
	s := newTestServer(t)
	now := time.Now().UTC()

	adminID := hex.EncodeToString(bytes.Repeat([]byte{5}, 32))
	hash, err := auth.HashPassword("history-test-password")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	admin := store.Admin{
		ID:           adminID,
		Username:     "roger",
		DisplayName:  "Roger",
		PasswordHash: hash,
		CreatedAt:    now,
	}
	if err := s.store.CreateAdminWithPassword(admin); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	sess, err := s.auth.NewSession(&auth.User{ID: bytes.Repeat([]byte{5}, 32), Username: "roger", DisplayName: "Roger"}, "ip", "ua")
	if err != nil {
		t.Fatalf("new session: %v", err)
	}

	body := []byte(`{"display_name":"Alice","issue":"Browser details","client_info":{"platform":"Linux","screen":"1920x1080","private_ips":["192.168.1.9"]}}`)
	req := httptest.NewRequest(http.MethodPost, "http://localhost:8080/api/tickets", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "TestBrowser/1.0")
	req.RemoteAddr = "127.0.0.1:9999"
	req.Header.Set("X-Forwarded-For", "203.0.113.7")
	rec := httptest.NewRecorder()
	s.PublicHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	queue, err := s.tickets.Queue()
	if err != nil || len(queue) != 1 {
		t.Fatalf("queue = %#v, %v", queue, err)
	}
	ticket := queue[0]
	if ticket.ClientIP != "203.0.113.7" || ticket.ClientUserAgent == "" ||
		!strings.Contains(ticket.ClientInfo, `"platform":"Linux"`) {
		t.Fatalf("stored client details = %#v", ticket)
	}

	if err := s.tickets.Claim(ticket.ID, adminID); err != nil {
		t.Fatalf("claim: %v", err)
	}
	if err := s.tickets.Close(ticket.ID, "admin", adminID); err != nil {
		t.Fatalf("close: %v", err)
	}

	historyReq := httptest.NewRequest(http.MethodGet, "http://localhost:8081/admin/api/history", nil)
	historyReq.AddCookie(&http.Cookie{Name: "remote_admin", Value: sess.RawToken})
	historyRec := httptest.NewRecorder()
	s.AdminHandler().ServeHTTP(historyRec, historyReq)
	if historyRec.Code != http.StatusOK {
		t.Fatalf("history: %d %s", historyRec.Code, historyRec.Body.String())
	}
	var history struct {
		Tickets []adminTicketView `json:"tickets"`
	}
	if err := json.Unmarshal(historyRec.Body.Bytes(), &history); err != nil {
		t.Fatalf("history json: %v", err)
	}
	if len(history.Tickets) != 1 || history.Tickets[0].Status != "closed" {
		t.Fatalf("history = %#v", history.Tickets)
	}
	if history.Tickets[0].ClientIP != "203.0.113.7" ||
		history.Tickets[0].ClientInfo["platform"] != "Linux" {
		t.Fatalf("history client details = %#v", history.Tickets[0])
	}

	second, _, err := s.tickets.Create("Bob", "Delete me", "ip-2")
	if err != nil {
		t.Fatalf("create second: %v", err)
	}
	if err := s.tickets.Delete(second.ID, adminID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	historyRec = httptest.NewRecorder()
	s.AdminHandler().ServeHTTP(historyRec, historyReq)
	if err := json.Unmarshal(historyRec.Body.Bytes(), &history); err != nil {
		t.Fatalf("history json after delete: %v", err)
	}
	foundDeleted := false
	for _, item := range history.Tickets {
		if item.ID == second.ID && item.Status == "deleted" {
			foundDeleted = true
		}
	}
	if !foundDeleted {
		t.Fatalf("deleted ticket missing from history: %#v", history.Tickets)
	}
	openQueue, _ := s.tickets.Queue()
	if len(openQueue) != 0 {
		t.Fatalf("deleted ticket still open: %#v", openQueue)
	}
}

func TestRelayViewSessionEndpoints(t *testing.T) {
	s := newTestServer(t)
	now := time.Now().UTC()

	userID := bytes.Repeat([]byte{7}, 32)
	admin := store.Admin{
		ID:           hex.EncodeToString(userID),
		Username:     "roger",
		DisplayName:  "Roger",
		PasswordHash: "test-hash",
		CreatedAt:    now,
	}
	if err := s.store.CreateAdminWithPassword(admin); err != nil {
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
	if err := s.store.SetStepUp(sess.Data.IDHash, now); err != nil {
		t.Fatalf("set step-up: %v", err)
	}

	viewURL := "http://localhost:8081/admin/api/tickets/" + ticket.ID + "/view"
	startView := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, viewURL, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", sess.CSRFToken)
		req.AddCookie(&http.Cookie{Name: "remote_admin", Value: sess.RawToken})
		rec := httptest.NewRecorder()
		s.AdminHandler().ServeHTTP(rec, req)
		return rec
	}

	rec := startView(`{"mode":"bogus"}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_mode") {
		t.Fatalf("invalid mode: %d %s", rec.Code, rec.Body.String())
	}

	rec = startView(`{"mode":"relay"}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"mode":"relay"`) {
		t.Fatalf("relay view start: %d %s", rec.Code, rec.Body.String())
	}

	req := httptest.NewRequest(http.MethodPost, "http://localhost:8080/api/tickets/view/join", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: "remote_ticket", Value: secret})
	rec = httptest.NewRecorder()
	s.PublicHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"mode":"relay"`) {
		t.Fatalf("relay view join: %d %s", rec.Code, rec.Body.String())
	}
}

func TestRelayModeWebSocket(t *testing.T) {
	s := newTestServer(t)
	now := time.Now().UTC()

	userID := bytes.Repeat([]byte{8}, 32)
	admin := store.Admin{
		ID:           hex.EncodeToString(userID),
		Username:     "roger",
		DisplayName:  "Roger",
		PasswordHash: "test-hash",
		CreatedAt:    now,
	}
	if err := s.store.CreateAdminWithPassword(admin); err != nil {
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
	vs := store.ViewSession{
		ID:        newRequestID(),
		TicketID:  ticket.ID,
		AdminID:   admin.ID,
		Status:    "pending",
		Mode:      "relay",
		CreatedAt: now,
	}
	if err := s.store.CreateViewSession(vs); err != nil {
		t.Fatalf("create view: %v", err)
	}

	adminSrv := httptest.NewServer(s.AdminHandler())
	defer adminSrv.Close()
	userSrv := httptest.NewServer(s.PublicHandler())
	defer userSrv.Close()

	dial := func(base, path, origin, cookie string) *websocket.Conn {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, resp, err := websocket.Dial(ctx, strings.Replace(base, "http", "ws", 1)+path, &websocket.DialOptions{
			HTTPHeader: http.Header{
				"Origin": []string{origin},
				"Cookie": []string{cookie},
			},
		})
		if err != nil {
			if resp != nil {
				resp.Body.Close()
			}
			t.Fatalf("dial %s: %v", path, err)
		}
		t.Cleanup(func() { _ = conn.Close(websocket.StatusNormalClosure, "") })
		return conn
	}

	adminConn := dial(adminSrv.URL, "/admin/api/ws", "http://localhost:8081", "remote_admin="+sess.RawToken)
	userConn := dial(userSrv.URL, "/api/ws", "http://localhost:8080", "remote_ticket="+secret)

	readText := func(conn *websocket.Conn, want string) view.Signal {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		typ, data, err := conn.Read(ctx)
		if err != nil {
			t.Fatalf("read %s: %v", want, err)
		}
		if typ != websocket.MessageText {
			t.Fatalf("read %s type = %v, want text", want, typ)
		}
		var sig view.Signal
		if err := json.Unmarshal(data, &sig); err != nil {
			t.Fatalf("read %s json: %v", want, err)
		}
		if sig.Type != want {
			t.Fatalf("message type = %q, want %q", sig.Type, want)
		}
		return sig
	}

	sendSignal := func(conn *websocket.Conn, sig view.Signal) {
		t.Helper()
		data, err := json.Marshal(sig)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := conn.Write(ctx, websocket.MessageText, data); err != nil {
			t.Fatalf("write: %v", err)
		}
	}

	sendSignal(adminConn, view.Signal{Type: "join", SessionID: vs.ID})
	readText(adminConn, "state")
	sendSignal(userConn, view.Signal{Type: "join", SessionID: vs.ID})
	readText(userConn, "state")
	readText(adminConn, "peer_ready")
	readText(userConn, "peer_ready")

	sendSignal(adminConn, view.Signal{Type: "offer", SDP: json.RawMessage(`{}`)})
	if sig := readText(adminConn, "error"); !strings.Contains(sig.Message, "not valid") {
		t.Fatalf("offer in relay mode = %q", sig.Message)
	}

	frame := []byte{0xff, 0xd8, 0xff, 0xe0, 1, 2, 3, 4}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := userConn.Write(ctx, websocket.MessageBinary, frame); err != nil {
		t.Fatalf("write frame: %v", err)
	}
	typ, data, err := adminConn.Read(ctx)
	if err != nil {
		t.Fatalf("read frame: %v", err)
	}
	if typ != websocket.MessageBinary || !bytes.Equal(data, frame) {
		t.Fatalf("relayed frame = type %v, %v", typ, data)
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
