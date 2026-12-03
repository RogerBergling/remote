package tickets

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/RogerBergling/remote/internal/store"
)

func testService(t *testing.T) *Service {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "remote.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return New(st, nil, nil)
}

func TestCreateStatusClaimClose(t *testing.T) {
	svc := testService(t)

	ticket, secret, err := svc.Create("Alice", "Printer is on fire", "ip-hash")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if ticket.PublicRef == "" || secret == "" {
		t.Fatalf("ticket = %#v, secret = %q", ticket, secret)
	}

	got, err := svc.Status(secret)
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if got.ID != ticket.ID || got.Status != "waiting" {
		t.Fatalf("status = %#v", got)
	}

	if err := svc.Claim(ticket.ID, "admin-id"); err != nil {
		t.Fatalf("claim: %v", err)
	}
	got, _ = svc.Status(secret)
	if got.Status != "claimed" {
		t.Fatalf("status after claim = %q", got.Status)
	}

	if err := svc.Close(ticket.ID, "admin", "admin-id"); err != nil {
		t.Fatalf("close: %v", err)
	}
	got, _ = svc.Status(secret)
	if got.Status != "closed" {
		t.Fatalf("status after close = %q", got.Status)
	}
}

func TestInvalidInput(t *testing.T) {
	svc := testService(t)
	if _, _, err := svc.Create("", "issue", "ip"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty name err = %v", err)
	}
	if _, _, err := svc.Create("Alice", "", "ip"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty issue err = %v", err)
	}
	if _, _, err := svc.Create("Alice", "issue", "ip"); err != nil {
		t.Fatalf("valid create: %v", err)
	}
	if _, _, err := svc.Create("Alice", "second issue", "ip"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("rate limit err = %v", err)
	}
}

func TestQueue(t *testing.T) {
	svc := testService(t)
	if _, _, err := svc.Create("Alice", "issue", "ip-1"); err != nil {
		t.Fatalf("create: %v", err)
	}
	queue, err := svc.Queue()
	if err != nil {
		t.Fatalf("queue: %v", err)
	}
	if len(queue) != 1 {
		t.Fatalf("queue length = %d", len(queue))
	}
}

func TestSpamAndDelete(t *testing.T) {
	svc := testService(t)
	ticket, _, err := svc.Create("Spammer", "buy things", "ip")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := svc.MarkSpam(ticket.ID, "admin-id"); err != nil {
		t.Fatalf("spam: %v", err)
	}
	queue, _ := svc.Queue()
	if len(queue) != 0 {
		t.Fatalf("spam ticket still in queue: %#v", queue)
	}

	second, secondSecret, err := svc.Create("Alice", "real issue", "ip2")
	if err != nil {
		t.Fatalf("second create: %v", err)
	}
	if err := svc.Delete(second.ID, "admin-id"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := svc.Status(secondSecret); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted ticket status err = %v", err)
	}
}

func TestTicketChat(t *testing.T) {
	svc := testService(t)
	ticket, secret, err := svc.Create("Alice", "Issue", "ip")
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	msg, err := svc.AddUserMessage(secret, "hello")
	if err != nil {
		t.Fatalf("user message: %v", err)
	}
	if msg.Sender != "user" || msg.Body != "hello" {
		t.Fatalf("message = %#v", msg)
	}
	if _, err := svc.AddUserMessage(secret, "again"); !errors.Is(err, ErrMessageRate) {
		t.Fatalf("rate limit err = %v", err)
	}

	reply, err := svc.AddAdminMessage(ticket.ID, "admin-id", "hi")
	if err != nil {
		t.Fatalf("admin message: %v", err)
	}
	if reply.Sender != "admin" {
		t.Fatalf("reply = %#v", reply)
	}

	messages, err := svc.UserMessages(secret, time.Time{})
	if err != nil {
		t.Fatalf("user messages: %v", err)
	}
	if len(messages) != 2 {
		t.Fatalf("messages = %#v", messages)
	}

	if err := svc.Close(ticket.ID, "admin", "admin-id"); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := svc.AddUserMessage(secret, "closed"); !errors.Is(err, ErrConflict) {
		t.Fatalf("closed message err = %v", err)
	}
	queue, err := svc.Queue()
	if err != nil {
		t.Fatalf("queue after close: %v", err)
	}
	if len(queue) != 0 {
		t.Fatalf("closed ticket visible in queue: %#v", queue)
	}
}
