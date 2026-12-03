package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/RogerBergling/remote/internal/auth"
	"github.com/RogerBergling/remote/internal/events"
	"github.com/RogerBergling/remote/internal/tickets"
)

// publishTicket wakes the ticket holder and the admin queue after a ticket or
// view-state change.
func (s *Server) publishTicket(ticketID string) {
	s.events.Publish(events.Event{Type: events.TypeTicket, TicketID: ticketID})
	s.events.Publish(events.Event{Type: events.TypeQueue})
}

// publishMessage wakes the other side after a chat message is stored.
func (s *Server) publishMessage(ticketID string) {
	s.events.Publish(events.Event{Type: events.TypeMessage, TicketID: ticketID})
}

func (s *Server) handleUserEvents(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(s.ticketCookieName())
	if err != nil || cookie.Value == "" {
		writeError(w, http.StatusNotFound, "not_found", "No open ticket in this browser.")
		return
	}
	ticket, err := s.tickets.Status(cookie.Value)
	if err != nil {
		if errors.Is(err, tickets.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "No open ticket in this browser.")
			return
		}
		s.logger.Error("ticket events", "error", err)
		writeError(w, http.StatusInternalServerError, "internal", "Could not read the ticket.")
		return
	}
	if ticket.Status != "waiting" && ticket.Status != "claimed" {
		writeError(w, http.StatusConflict, "conflict", "The ticket is closed or expired.")
		return
	}

	s.streamEvents(w, r, func(event events.Event) bool {
		return event.TicketID == ticket.ID
	})
}

func (s *Server) handleAdminEvents(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	s.streamEvents(w, r, func(events.Event) bool { return true })
}

// streamEvents keeps an SSE connection open and sends small JSON wake-up
// notifications. It deliberately does not include ticket or message content;
// the browser fetches that through the normal authenticated API.
func (s *Server) streamEvents(w http.ResponseWriter, r *http.Request, accept func(events.Event) bool) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "internal", "Streaming is not supported.")
		return
	}

	// Subscribe before the response is flushed so an update published during
	// the handshake is not lost.
	ch, cancel, ok := s.events.Subscribe()
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "busy", "Too many live update connections. Retry shortly.")
		return
	}
	defer cancel()

	// SSE is long-lived. Clear the request deadlines set by the HTTP server.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})

	headers := w.Header()
	headers.Set("Content-Type", "text/event-stream; charset=utf-8")
	headers.Set("Cache-Control", "no-store")
	headers.Set("Connection", "keep-alive")
	headers.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if _, err := io.WriteString(w, "retry: 3000\n\n"); err != nil {
		return
	}
	flusher.Flush()

	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()

	for {
		select {
		case event, open := <-ch:
			if !open {
				return
			}
			if !accept(event) {
				continue
			}
			payload, err := json.Marshal(event)
			if err != nil {
				continue
			}
			if _, err := fmt.Fprintf(w, "data: %s\n\n", payload); err != nil {
				return
			}
			flusher.Flush()
		case <-heartbeat.C:
			if _, err := io.WriteString(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case <-r.Context().Done():
			return
		}
	}
}
