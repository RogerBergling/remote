package httpapi

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/RogerBergling/remote/internal/events"
)

func TestUserEventsRequireTicket(t *testing.T) {
	s := newTestServer(t)
	rec := request(t, s.PublicHandler(), http.MethodGet, "http://localhost:8080/api/tickets/events", nil, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
}

func TestAdminEventsRequireAuth(t *testing.T) {
	s := newTestServer(t)
	rec := request(t, s.AdminHandler(), http.MethodGet, "http://localhost:8081/admin/api/events", nil, "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

func TestUserEventsPushMessage(t *testing.T) {
	s := newTestServer(t)
	ticket, secret, err := s.tickets.Create("Alice", "The printer is on fire", "test-ip")
	if err != nil {
		t.Fatalf("create ticket: %v", err)
	}

	server := httptest.NewServer(s.PublicHandler())
	defer server.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/api/tickets/events", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.AddCookie(&http.Cookie{Name: "remote_ticket", Value: secret})
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("open events: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", response.StatusCode)
	}

	s.publishMessage(ticket.ID)

	reader := bufio.NewReader(response.Body)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read event: %v", err)
		}
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		var event events.Event
		if err := json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(line, "data: "))), &event); err != nil {
			t.Fatalf("decode event: %v", err)
		}
		if event.Type != events.TypeMessage || event.TicketID != ticket.ID {
			t.Fatalf("event = %#v", event)
		}
		return
	}
}
