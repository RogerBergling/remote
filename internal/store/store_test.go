package store

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "remote.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestPasswordColumnMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`CREATE TABLE admin_user (
		id TEXT PRIMARY KEY,
		username TEXT NOT NULL UNIQUE COLLATE NOCASE,
		display_name TEXT NOT NULL,
		created_at INTEGER NOT NULL,
		disabled_at INTEGER
	)`); err != nil {
		t.Fatal(err)
	}
	_ = raw.Close()

	st, err := Open(path)
	if err != nil {
		t.Fatalf("open migrated db: %v", err)
	}
	defer st.Close()
	if _, err := st.DB().Exec(`SELECT password_hash FROM admin_user`); err != nil {
		t.Fatalf("password_hash column missing: %v", err)
	}
}

func TestBootstrapLifecycle(t *testing.T) {
	st := openTestStore(t)
	raw := "one-time-token"
	expires := time.Now().Add(time.Hour)

	if err := st.EnsureBootstrapToken(raw, expires); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	if err := st.ValidateBootstrapToken(raw); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if err := st.ValidateBootstrapToken("wrong"); err == nil {
		t.Fatal("wrong token accepted")
	}
	if err := st.ConsumeBootstrapTokenHash(HashToken(raw)); err != nil {
		t.Fatalf("consume: %v", err)
	}
	if err := st.ValidateBootstrapToken(raw); err == nil {
		t.Fatal("used token accepted")
	}
}

func TestAdminAndCredential(t *testing.T) {
	st := openTestStore(t)
	now := time.Now().UTC()
	admin := Admin{ID: "admin-id", Username: "roger", DisplayName: "Roger", CreatedAt: now}
	cred := CredentialRecord{
		ID:         "credential-id",
		UserID:     admin.ID,
		Label:      "test key",
		Credential: webauthn.Credential{ID: []byte{1, 2, 3}},
		CreatedAt:  now,
		LastUsedAt: now,
	}
	if err := st.CreateAdminWithCredential(admin, cred); err != nil {
		t.Fatalf("create admin: %v", err)
	}

	has, err := st.HasAdmin()
	if err != nil || !has {
		t.Fatalf("HasAdmin = %v, %v", has, err)
	}
	got, err := st.AdminByUsername("ROGER")
	if err != nil {
		t.Fatalf("AdminByUsername: %v", err)
	}
	if got.ID != admin.ID || got.DisplayName != "Roger" {
		t.Fatalf("admin = %#v", got)
	}
	creds, err := st.CredentialsByUser(admin.ID)
	if err != nil {
		t.Fatalf("credentials: %v", err)
	}
	if len(creds) != 1 || creds[0].Label != "test key" {
		t.Fatalf("credentials = %#v", creds)
	}

	if err := st.EnsureBootstrapToken("ignored", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("ensure with admin: %v", err)
	}
	if err := st.ValidateBootstrapToken("ignored"); err == nil {
		t.Fatal("bootstrap token should be removed once an admin exists")
	}
}

func TestSessionLifecycle(t *testing.T) {
	st := openTestStore(t)
	now := time.Now().UTC()
	admin := Admin{ID: "admin-id", Username: "roger", DisplayName: "Roger", CreatedAt: now}
	cred := CredentialRecord{
		ID:         "credential-id",
		UserID:     admin.ID,
		Label:      "test",
		Credential: webauthn.Credential{ID: []byte{1}},
		CreatedAt:  now,
		LastUsedAt: now,
	}
	if err := st.CreateAdminWithCredential(admin, cred); err != nil {
		t.Fatalf("create admin: %v", err)
	}

	sess := Session{
		IDHash:     "session-hash",
		UserID:     admin.ID,
		CSRFToken:  "csrf",
		CreatedAt:  now,
		LastSeenAt: now,
		ExpiresAt:  now.Add(time.Hour),
	}
	if err := st.CreateSession(sess); err != nil {
		t.Fatalf("create session: %v", err)
	}
	got, err := st.SessionByHash("session-hash")
	if err != nil {
		t.Fatalf("get session: %v", err)
	}
	if got.CSRFToken != "csrf" {
		t.Fatalf("csrf = %q", got.CSRFToken)
	}
	if err := st.SetStepUp("session-hash", now.Add(time.Minute)); err != nil {
		t.Fatalf("step up: %v", err)
	}
	got, _ = st.SessionByHash("session-hash")
	if got.StepUpAt.IsZero() {
		t.Fatal("step-up time not set")
	}
	if err := st.RevokeSession("session-hash", now); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	got, _ = st.SessionByHash("session-hash")
	if got.RevokedAt == nil {
		t.Fatal("session not revoked")
	}
}

func TestTicketLifecycle(t *testing.T) {
	st := openTestStore(t)
	now := time.Now().UTC()
	ticket := Ticket{
		ID:          "ticket-id",
		PublicRef:   "R-TEST01",
		DisplayName: "Alice",
		Issue:       "Printer",
		Status:      "waiting",
		CreatedAt:   now,
		ExpiresAt:   now.Add(time.Hour),
		IPHash:      "ip-hash",
	}
	if err := st.CreateTicketWithSecret(ticket, HashToken("secret")); err != nil {
		t.Fatalf("create ticket: %v", err)
	}
	got, err := st.TicketBySecret("secret")
	if err != nil {
		t.Fatalf("ticket by secret: %v", err)
	}
	if got.PublicRef != "R-TEST01" {
		t.Fatalf("ticket = %#v", got)
	}
	ok, err := st.ClaimTicket(ticket.ID, "admin-id", now, now.Add(time.Hour))
	if err != nil || !ok {
		t.Fatalf("claim = %v, %v", ok, err)
	}
	got, _ = st.TicketByID(ticket.ID)
	if got.Status != "claimed" || got.ClaimedAt == nil {
		t.Fatalf("claimed ticket = %#v", got)
	}
	ok, err = st.CloseTicket(ticket.ID, now)
	if err != nil || !ok {
		t.Fatalf("close = %v, %v", ok, err)
	}
	got, _ = st.TicketByID(ticket.ID)
	if got.Status != "closed" || got.ClosedAt == nil {
		t.Fatalf("closed ticket = %#v", got)
	}
}

func TestSpamAndDeleteTicket(t *testing.T) {
	st := openTestStore(t)
	now := time.Now().UTC()
	ticket := Ticket{
		ID:          "ticket-spam",
		PublicRef:   "R-SPAM01",
		DisplayName: "Spammer",
		Issue:       "buy things",
		Status:      "waiting",
		CreatedAt:   now,
		ExpiresAt:   now.Add(time.Hour),
	}
	if err := st.CreateTicketWithSecret(ticket, HashToken("secret")); err != nil {
		t.Fatalf("create: %v", err)
	}
	ok, err := st.MarkTicketSpam(ticket.ID, now)
	if err != nil || !ok {
		t.Fatalf("spam = %v, %v", ok, err)
	}
	got, _ := st.TicketByID(ticket.ID)
	if got.Status != "spam" {
		t.Fatalf("status = %q", got.Status)
	}

	deleteTicket := ticket
	deleteTicket.ID = "ticket-delete"
	deleteTicket.PublicRef = "R-DEL001"
	if err := st.CreateTicketWithSecret(deleteTicket, HashToken("secret2")); err != nil {
		t.Fatalf("create delete ticket: %v", err)
	}
	if err := st.AddTicketMessage(TicketMessage{
		ID: "m1", TicketID: deleteTicket.ID, Sender: "user", Body: "hi", CreatedAt: now,
	}); err != nil {
		t.Fatalf("message: %v", err)
	}
	ok, err = st.DeleteTicket(deleteTicket.ID)
	if err != nil || !ok {
		t.Fatalf("delete = %v, %v", ok, err)
	}
	if _, err := st.TicketByID(deleteTicket.ID); err != ErrNotFound {
		t.Fatalf("deleted ticket = %v", err)
	}
	if messages, err := st.TicketMessages(deleteTicket.ID, time.Time{}); err != nil || len(messages) != 0 {
		t.Fatalf("cascade messages = %#v, %v", messages, err)
	}
}

func TestTicketClientInfoAndSoftDelete(t *testing.T) {
	st := openTestStore(t)
	now := time.Now().UTC()
	ticket := Ticket{
		ID:              "ticket-client",
		PublicRef:       "R-CLIENT1",
		DisplayName:     "Alice",
		Issue:           "Connection problem",
		Status:          "waiting",
		CreatedAt:       now,
		ExpiresAt:       now.Add(time.Hour),
		IPHash:          "hash",
		ClientIP:        "203.0.113.9",
		ClientUserAgent: "TestBrowser/1.0",
		ClientInfo:      `{"platform":"Linux","private_ips":["192.168.1.5"]}`,
	}
	if err := st.CreateTicketWithSecret(ticket, HashToken("client-secret")); err != nil {
		t.Fatalf("create: %v", err)
	}
	got, err := st.TicketBySecretHash(HashToken("client-secret"))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got.ClientIP != ticket.ClientIP || got.ClientUserAgent != ticket.ClientUserAgent ||
		!strings.Contains(got.ClientInfo, "192.168.1.5") {
		t.Fatalf("client fields = %#v", got)
	}

	ok, err := st.MarkTicketDeleted(ticket.ID, now.Add(time.Minute))
	if err != nil || !ok {
		t.Fatalf("soft delete = %v, %v", ok, err)
	}
	if _, err := st.TicketBySecretHash(HashToken("client-secret")); err != ErrNotFound {
		t.Fatalf("public load after delete = %v", err)
	}
	got, err = st.TicketByID(ticket.ID)
	if err != nil || got.Status != "deleted" || got.ClosedAt == nil {
		t.Fatalf("deleted ticket = %#v, %v", got, err)
	}
	history, err := st.RecentTicketsByStatus([]string{"closed", "expired", "spam", "deleted"}, 10)
	if err != nil || len(history) != 1 || history[0].ID != ticket.ID {
		t.Fatalf("history = %#v, %v", history, err)
	}
}

func TestExpireTickets(t *testing.T) {
	st := openTestStore(t)
	now := time.Now().UTC()
	ticket := Ticket{
		ID:          "ticket-id",
		PublicRef:   "R-OLD001",
		DisplayName: "Alice",
		Issue:       "Old",
		Status:      "waiting",
		CreatedAt:   now.Add(-time.Hour),
		ExpiresAt:   now.Add(-time.Minute),
	}
	if err := st.CreateTicketWithSecret(ticket, HashToken("secret")); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := st.ExpireTickets(now); err != nil {
		t.Fatalf("expire: %v", err)
	}
	got, _ := st.TicketByID(ticket.ID)
	if got.Status != "expired" {
		t.Fatalf("status = %q", got.Status)
	}
}

func TestTicketMessages(t *testing.T) {
	st := openTestStore(t)
	now := time.Now().UTC()
	ticket := Ticket{
		ID:          "ticket-id",
		PublicRef:   "R-CHAT01",
		DisplayName: "Alice",
		Issue:       "Chat",
		Status:      "waiting",
		CreatedAt:   now,
		ExpiresAt:   now.Add(time.Hour),
	}
	if err := st.CreateTicketWithSecret(ticket, HashToken("secret")); err != nil {
		t.Fatalf("create ticket: %v", err)
	}

	if err := st.AddTicketMessage(TicketMessage{
		ID: "m1", TicketID: ticket.ID, Sender: "user", Body: "hello", CreatedAt: now,
	}); err != nil {
		t.Fatalf("add user message: %v", err)
	}
	if err := st.AddTicketMessage(TicketMessage{
		ID: "m2", TicketID: ticket.ID, Sender: "admin", Body: "hi", CreatedAt: now.Add(2 * time.Second),
	}); err != nil {
		t.Fatalf("add admin message: %v", err)
	}

	all, err := st.TicketMessages(ticket.ID, time.Time{})
	if err != nil {
		t.Fatalf("messages: %v", err)
	}
	if len(all) != 2 || all[0].Body != "hello" || all[1].Sender != "admin" {
		t.Fatalf("messages = %#v", all)
	}

	since, err := st.TicketMessages(ticket.ID, now.Add(time.Second))
	if err != nil {
		t.Fatalf("messages since: %v", err)
	}
	if len(since) != 1 || since[0].ID != "m2" {
		t.Fatalf("messages since = %#v", since)
	}
}

func TestViewSessionLifecycle(t *testing.T) {
	st := openTestStore(t)
	now := time.Now().UTC()
	ticket := Ticket{
		ID:          "ticket-id",
		PublicRef:   "R-VIEW01",
		DisplayName: "Alice",
		Issue:       "View",
		Status:      "claimed",
		CreatedAt:   now,
		ExpiresAt:   now.Add(time.Hour),
	}
	if err := st.CreateTicketWithSecret(ticket, HashToken("secret")); err != nil {
		t.Fatalf("create ticket: %v", err)
	}

	vs := ViewSession{
		ID:        "view-id",
		TicketID:  ticket.ID,
		AdminID:   "admin-id",
		Status:    "pending",
		Mode:      "relay",
		CreatedAt: now,
	}
	if err := st.CreateViewSession(vs); err != nil {
		t.Fatalf("create view: %v", err)
	}
	active, err := st.ActiveViewSessionByTicket(ticket.ID)
	if err != nil {
		t.Fatalf("active view: %v", err)
	}
	if active.ID != vs.ID || active.Status != "pending" || active.Mode != "relay" {
		t.Fatalf("active = %#v", active)
	}

	started, err := st.StartViewSession(vs.ID, now.Add(time.Second))
	if err != nil || !started {
		t.Fatalf("start = %v, %v", started, err)
	}
	got, _ := st.ViewSessionByID(vs.ID)
	if got.Status != "active" || got.StartedAt == nil || got.ConsentAt == nil || got.Mode != "relay" {
		t.Fatalf("started session = %#v", got)
	}

	started, err = st.StartViewSession(vs.ID, now.Add(2*time.Second))
	if err != nil || started {
		t.Fatalf("second start = %v, %v", started, err)
	}

	ended, err := st.EndViewSession(vs.ID, "admin", now.Add(3*time.Second))
	if err != nil || !ended {
		t.Fatalf("end = %v, %v", ended, err)
	}
	if _, err := st.ActiveViewSessionByTicket(ticket.ID); err != ErrNotFound {
		t.Fatalf("active after end = %v", err)
	}
}
