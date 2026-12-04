package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/RogerBergling/remote/internal/auth"
	"github.com/RogerBergling/remote/internal/store"
	"github.com/RogerBergling/remote/internal/tickets"
)

type adminTicketView struct {
	ID          string           `json:"id"`
	Reference   string           `json:"reference"`
	DisplayName string           `json:"display_name"`
	Issue       string           `json:"issue"`
	Status      string           `json:"status"`
	CreatedAt   string           `json:"created_at"`
	ExpiresAt   string           `json:"expires_at"`
	ClaimedAt   *string          `json:"claimed_at,omitempty"`
	ClosedAt    *string          `json:"closed_at,omitempty"`
	ClientIP    string           `json:"client_ip,omitempty"`
	UserAgent   string           `json:"user_agent,omitempty"`
	ClientInfo  map[string]any   `json:"client_info,omitempty"`
	View        *viewSessionView `json:"view_session,omitempty"`
}

func (s *Server) handleBootstrapStatus(w http.ResponseWriter, r *http.Request) {
	hasAdmin, err := s.store.HasAdmin()
	if err != nil {
		s.logger.Error("bootstrap status", "error", err)
		writeError(w, http.StatusInternalServerError, "internal", "Could not read setup state.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"needs_bootstrap": !hasAdmin})
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	passkeys, _ := s.store.CredentialsByUser(sess.Data.UserID)
	admin, _ := s.store.AdminByID(sess.Data.UserID)
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"username":      sess.User.Username,
		"display_name":  sess.User.DisplayName,
		"csrf":          sess.CSRFToken,
		"step_up_fresh": sess.StepUpFresh(),
		"has_password":  admin.PasswordHash != "",
		"passkey_count": len(passkeys),
		"email_enabled": s.notifier.Enabled(),
	})
}

func (s *Server) handleEmailTest(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	if !s.notifier.Enabled() {
		writeError(w, http.StatusServiceUnavailable, "email_disabled", "SMTP notifications are not configured. Set SMTP_HOST, SMTP_FROM, and SMTP_TO in the server environment.")
		return
	}
	if err := s.notifier.SendTest(); err != nil {
		s.logger.Warn("test email failed", "error", err)
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error":   "email_failed",
			"message": "The SMTP server did not accept the test email.",
			"detail":  err.Error(),
		})
		return
	}
	_ = s.store.Audit("admin", sess.Data.UserID, "email.test", "admin", sess.Data.UserID, s.ipHash(r), nil)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	if err := s.auth.Revoke(sess); err != nil {
		s.logger.Error("revoke session", "error", err)
	}
	s.clearSessionCookie(w, r)
	s.clearChallengeCookie(w, r)
	_ = s.store.Audit("admin", sess.Data.UserID, "auth.logout", "admin", sess.Data.UserID, s.ipHash(r), nil)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleQueue(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	list, err := s.tickets.Queue()
	if err != nil {
		s.logger.Error("list queue", "error", err)
		writeError(w, http.StatusInternalServerError, "internal", "Could not read the queue.")
		return
	}
	out := make([]adminTicketView, 0, len(list))
	for i := range list {
		view := toAdminTicketView(&list[i])
		if vs, err := s.store.ActiveViewSessionByTicket(list[i].ID); err == nil {
			view.View = toViewSessionView(&vs)
		}
		out = append(out, view)
	}
	writeJSON(w, http.StatusOK, map[string]any{"tickets": out})
}

func (s *Server) handleHistory(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	list, err := s.tickets.History(200)
	if err != nil {
		s.logger.Error("list history", "error", err)
		writeError(w, http.StatusInternalServerError, "internal", "Could not read the ticket history.")
		return
	}
	out := make([]adminTicketView, 0, len(list))
	for i := range list {
		out = append(out, toAdminTicketView(&list[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"tickets": out})
}

func (s *Server) handleClaim(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "invalid", "Missing ticket ID.")
		return
	}
	if err := s.tickets.Claim(id, sess.Data.UserID); err != nil {
		if errors.Is(err, tickets.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "The ticket is no longer waiting.")
			return
		}
		s.logger.Error("claim ticket", "error", err)
		writeError(w, http.StatusInternalServerError, "internal", "Could not claim the ticket.")
		return
	}
	s.publishTicket(id)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleClose(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "invalid", "Missing ticket ID.")
		return
	}
	if err := s.tickets.Close(id, "admin", sess.Data.UserID); err != nil {
		if errors.Is(err, tickets.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "The ticket is already closed.")
			return
		}
		s.logger.Error("close ticket", "error", err)
		writeError(w, http.StatusInternalServerError, "internal", "Could not close the ticket.")
		return
	}
	s.hub.EndTicket(id, "admin")
	s.publishTicket(id)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleSpam(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "invalid", "Missing ticket ID.")
		return
	}
	s.hub.EndTicket(id, "admin")
	if err := s.tickets.MarkSpam(id, sess.Data.UserID); err != nil {
		if errors.Is(err, tickets.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "The ticket is no longer open.")
			return
		}
		s.logger.Error("mark ticket spam", "error", err)
		writeError(w, http.StatusInternalServerError, "internal", "Could not mark the ticket.")
		return
	}
	s.publishTicket(id)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "invalid", "Missing ticket ID.")
		return
	}
	s.hub.EndTicket(id, "admin")
	if err := s.tickets.Delete(id, sess.Data.UserID); err != nil {
		if errors.Is(err, tickets.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "Ticket not found.")
			return
		}
		s.logger.Error("delete ticket", "error", err)
		writeError(w, http.StatusInternalServerError, "internal", "Could not delete the ticket.")
		return
	}
	s.publishTicket(id)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handlePasskeys(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	records, err := s.store.CredentialsByUser(sess.Data.UserID)
	if err != nil {
		s.logger.Error("list passkeys", "error", err)
		writeError(w, http.StatusInternalServerError, "internal", "Could not read passkeys.")
		return
	}
	type view struct {
		ID         string `json:"id"`
		Label      string `json:"label"`
		CreatedAt  string `json:"created_at"`
		LastUsedAt string `json:"last_used_at"`
	}
	out := make([]view, 0, len(records))
	for _, record := range records {
		out = append(out, view{
			ID:         record.ID,
			Label:      record.Label,
			CreatedAt:  record.CreatedAt.Format(time.RFC3339),
			LastUsedAt: record.LastUsedAt.Format(time.RFC3339),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"passkeys": out})
}

func toAdminTicketView(t *store.Ticket) adminTicketView {
	view := adminTicketView{
		ID:          t.ID,
		Reference:   t.PublicRef,
		DisplayName: t.DisplayName,
		Issue:       t.Issue,
		Status:      t.Status,
		CreatedAt:   t.CreatedAt.Format(time.RFC3339),
		ExpiresAt:   t.ExpiresAt.Format(time.RFC3339),
		ClientIP:    t.ClientIP,
		UserAgent:   t.ClientUserAgent,
	}
	if t.ClaimedAt != nil {
		v := t.ClaimedAt.Format(time.RFC3339)
		view.ClaimedAt = &v
	}
	if t.ClosedAt != nil {
		v := t.ClosedAt.Format(time.RFC3339)
		view.ClosedAt = &v
	}
	if t.ClientInfo != "" {
		_ = json.Unmarshal([]byte(t.ClientInfo), &view.ClientInfo)
	}
	return view
}
