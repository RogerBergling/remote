package httpapi

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/RogerBergling/remote/internal/auth"
	"github.com/RogerBergling/remote/internal/store"
	"github.com/RogerBergling/remote/internal/tickets"
)

type messageRequest struct {
	Body string `json:"body"`
}

type messageView struct {
	ID        string `json:"id"`
	Sender    string `json:"sender"`
	Body      string `json:"body"`
	CreatedAt string `json:"created_at"`
}

func toMessageView(m *store.TicketMessage) messageView {
	return messageView{
		ID:        m.ID,
		Sender:    m.Sender,
		Body:      m.Body,
		CreatedAt: m.CreatedAt.Format(time.RFC3339),
	}
}

func toMessageViews(messages []store.TicketMessage) []messageView {
	out := make([]messageView, 0, len(messages))
	for i := range messages {
		out = append(out, toMessageView(&messages[i]))
	}
	return out
}

func (s *Server) handleMeta(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"demo":         s.cfg.DemoMode,
		"support_name": s.cfg.SupportName,
		"phase":        "phase-2",
	})
}

func (s *Server) handleUserMessages(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(s.ticketCookieName())
	if err != nil || cookie.Value == "" {
		writeError(w, http.StatusNotFound, "not_found", "No open ticket in this browser.")
		return
	}
	messages, err := s.tickets.UserMessages(cookie.Value, parseAfter(r))
	if err != nil {
		if errors.Is(err, tickets.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "No open ticket in this browser.")
			return
		}
		s.logger.Error("user messages", "error", err)
		writeError(w, http.StatusInternalServerError, "internal", "Could not read messages.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"messages": toMessageViews(messages)})
}

func (s *Server) handleUserMessageSend(w http.ResponseWriter, r *http.Request) {
	if !s.checkOrigin(r, []string{s.cfg.PublicOrigin}) {
		s.writeOriginError(w, r)
		return
	}
	cookie, err := r.Cookie(s.ticketCookieName())
	if err != nil || cookie.Value == "" {
		writeError(w, http.StatusNotFound, "not_found", "No open ticket in this browser.")
		return
	}
	var req messageRequest
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Expected a JSON body.")
		return
	}
	msg, err := s.tickets.AddUserMessage(cookie.Value, req.Body)
	if err != nil {
		s.writeMessageError(w, err)
		return
	}
	s.publishMessage(msg.TicketID)
	writeJSON(w, http.StatusCreated, toMessageView(msg))
}

func (s *Server) handleAdminMessages(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	ticketID := r.PathValue("id")
	messages, err := s.tickets.AdminMessages(ticketID, parseAfter(r))
	if err != nil {
		s.logger.Error("admin messages", "error", err)
		writeError(w, http.StatusInternalServerError, "internal", "Could not read messages.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"messages": toMessageViews(messages)})
}

func (s *Server) handleAdminMessageSend(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	ticketID := r.PathValue("id")
	var req messageRequest
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Expected a JSON body.")
		return
	}
	msg, err := s.tickets.AddAdminMessage(ticketID, sess.Data.UserID, req.Body)
	if err != nil {
		s.writeMessageError(w, err)
		return
	}
	s.publishMessage(msg.TicketID)
	writeJSON(w, http.StatusCreated, toMessageView(msg))
}

func (s *Server) writeMessageError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, tickets.ErrInvalid):
		writeError(w, http.StatusBadRequest, "invalid_message", "Message must be 1-2000 characters.")
	case errors.Is(err, tickets.ErrMessageRate):
		writeError(w, http.StatusTooManyRequests, "rate_limited", "Wait a moment before sending another message.")
	case errors.Is(err, tickets.ErrConflict):
		writeError(w, http.StatusConflict, "conflict", "The ticket is closed or expired.")
	case errors.Is(err, tickets.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "Ticket not found.")
	default:
		s.logger.Error("ticket message", "error", err)
		writeError(w, http.StatusInternalServerError, "internal", "Could not save the message.")
	}
}

func parseAfter(r *http.Request) time.Time {
	raw := r.URL.Query().Get("after")
	if raw == "" {
		return time.Time{}
	}
	seconds, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || seconds < 0 {
		return time.Time{}
	}
	return time.Unix(seconds, 0).UTC()
}
