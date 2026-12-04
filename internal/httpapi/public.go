package httpapi

import (
	"errors"
	"net/http"
	"time"

	"github.com/RogerBergling/remote/internal/notify"
	"github.com/RogerBergling/remote/internal/store"
	"github.com/RogerBergling/remote/internal/tickets"
)

type createTicketRequest struct {
	DisplayName string         `json:"display_name"`
	Issue       string         `json:"issue"`
	ClientInfo  map[string]any `json:"client_info"`
}

type ticketView struct {
	Reference   string           `json:"reference"`
	Status      string           `json:"status"`
	DisplayName string           `json:"display_name"`
	Issue       string           `json:"issue"`
	CreatedAt   string           `json:"created_at"`
	ExpiresAt   string           `json:"expires_at"`
	ClaimedAt   *string          `json:"claimed_at,omitempty"`
	View        *viewSessionView `json:"view_session,omitempty"`
}

func (s *Server) handleCreateTicket(w http.ResponseWriter, r *http.Request) {
	if !s.checkOrigin(r, []string{s.cfg.PublicOrigin}) {
		s.writeOriginError(w, r)
		return
	}
	var req createTicketRequest
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Expected a JSON body.")
		return
	}
	clientInfo := req.ClientInfo
	if clientInfo == nil {
		clientInfo = make(map[string]any)
	}
	clientInfo["observed_ip"] = s.clientIP(r)
	clientInfo["observed_user_agent"] = r.UserAgent()
	if language := r.Header.Get("Accept-Language"); language != "" {
		clientInfo["accept_language"] = language
	}
	ticket, secret, err := s.tickets.CreateWithClient(req.DisplayName, req.Issue, s.ipHash(r), tickets.ClientDetails{
		IP:        s.clientIP(r),
		UserAgent: r.UserAgent(),
		Info:      clientInfo,
	})
	if err != nil {
		switch {
		case errors.Is(err, tickets.ErrInvalid):
			writeError(w, http.StatusBadRequest, "invalid_ticket", err.Error())
		case errors.Is(err, tickets.ErrRateLimited):
			writeError(w, http.StatusTooManyRequests, "rate_limited", "Too many open tickets. Try again later.")
		case errors.Is(err, tickets.ErrQueueFull):
			writeError(w, http.StatusServiceUnavailable, "queue_full", "The support queue is full. Try again later.")
		default:
			s.logger.Error("create ticket", "error", err)
			writeError(w, http.StatusInternalServerError, "internal", "Could not create the ticket.")
		}
		return
	}
	s.setTicketCookie(w, r, secret)
	s.notifier.NotifyTicket(notify.Ticket{
		Reference:   ticket.PublicRef,
		DisplayName: ticket.DisplayName,
		Issue:       ticket.Issue,
		CreatedAt:   ticket.CreatedAt,
	})
	s.publishTicket(ticket.ID)
	writeJSON(w, http.StatusCreated, toTicketView(ticket))
}

func (s *Server) handleTicketStatus(w http.ResponseWriter, r *http.Request) {
	secret := s.readCookie(r, "remote_ticket")
	if secret == "" {
		writeError(w, http.StatusNotFound, "not_found", "No open ticket in this browser.")
		return
	}
	ticket, err := s.tickets.Status(secret)
	if err != nil {
		if errors.Is(err, tickets.ErrNotFound) {
			s.clearTicketCookie(w, r)
			writeError(w, http.StatusNotFound, "not_found", "No open ticket in this browser.")
			return
		}
		s.logger.Error("ticket status", "error", err)
		writeError(w, http.StatusInternalServerError, "internal", "Could not read the ticket.")
		return
	}
	if ticket.Status != "waiting" && ticket.Status != "claimed" {
		s.hub.EndTicket(ticket.ID, "system")
		s.clearTicketCookie(w, r)
		writeError(w, http.StatusNotFound, "not_found", "No open ticket in this browser.")
		return
	}
	view := toTicketView(ticket)
	if vs, err := s.store.ActiveViewSessionByTicket(ticket.ID); err == nil {
		view.View = toViewSessionView(&vs)
	}
	// Refresh as a session cookie so an old persistent cookie from a previous
	// build becomes session-only on the next page load.
	s.setTicketCookie(w, r, secret)
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) handleTicketClose(w http.ResponseWriter, r *http.Request) {
	if !s.checkOrigin(r, []string{s.cfg.PublicOrigin}) {
		s.writeOriginError(w, r)
		return
	}
	secret := s.readCookie(r, "remote_ticket")
	if secret == "" {
		writeError(w, http.StatusNotFound, "not_found", "No open ticket in this browser.")
		return
	}
	ticket, err := s.tickets.Status(secret)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "No open ticket in this browser.")
		return
	}
	if err := s.tickets.Close(ticket.ID, "user", ""); err != nil {
		if errors.Is(err, tickets.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "The ticket is already closed.")
			return
		}
		s.logger.Error("close ticket", "error", err)
		writeError(w, http.StatusInternalServerError, "internal", "Could not close the ticket.")
		return
	}
	s.hub.EndTicket(ticket.ID, "user")
	s.publishTicket(ticket.ID)
	s.clearTicketCookie(w, r)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func toTicketView(t *store.Ticket) ticketView {
	view := ticketView{
		Reference:   t.PublicRef,
		Status:      t.Status,
		DisplayName: t.DisplayName,
		Issue:       t.Issue,
		CreatedAt:   t.CreatedAt.Format(time.RFC3339),
		ExpiresAt:   t.ExpiresAt.Format(time.RFC3339),
	}
	if t.ClaimedAt != nil {
		v := t.ClaimedAt.Format(time.RFC3339)
		view.ClaimedAt = &v
	}
	return view
}
