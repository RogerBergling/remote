package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/coder/websocket"

	"github.com/RogerBergling/remote/internal/auth"
	"github.com/RogerBergling/remote/internal/store"
	"github.com/RogerBergling/remote/internal/view"
)

type viewSessionView struct {
	ID        string  `json:"id"`
	Status    string  `json:"status"`
	Mode      string  `json:"mode,omitempty"`
	StartedAt *string `json:"started_at,omitempty"`
}

func toViewSessionView(v *store.ViewSession) *viewSessionView {
	if v == nil {
		return nil
	}
	out := &viewSessionView{ID: v.ID, Status: v.Status, Mode: v.Mode}
	if v.StartedAt != nil {
		value := v.StartedAt.Format(time.RFC3339)
		out.StartedAt = &value
	}
	return out
}

func (s *Server) handleViewStart(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	if !sess.StepUpFresh() {
		writeError(w, http.StatusForbidden, "step_up_required", "Verify with your password or passkey before starting a screen view.")
		return
	}
	var req struct {
		Mode string `json:"mode"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid_json", "Expected a JSON body.")
			return
		}
	}
	mode := req.Mode
	if mode == "" {
		mode = "webrtc"
	}
	if mode != "webrtc" && mode != "relay" {
		writeError(w, http.StatusBadRequest, "invalid_mode", "View mode must be webrtc or relay.")
		return
	}
	ticketID := r.PathValue("id")
	if ticketID == "" {
		writeError(w, http.StatusBadRequest, "invalid", "Missing ticket ID.")
		return
	}
	ticket, err := s.store.TicketByID(ticketID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "Ticket not found.")
			return
		}
		s.logger.Error("load ticket for view", "error", err)
		writeError(w, http.StatusInternalServerError, "internal", "Could not read the ticket.")
		return
	}
	if ticket.Status != "claimed" {
		writeError(w, http.StatusConflict, "conflict", "Claim the ticket before starting a view.")
		return
	}

	vs, err := s.store.ActiveViewSessionByTicket(ticketID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.logger.Error("active view session", "error", err)
		writeError(w, http.StatusInternalServerError, "internal", "Could not read the view session.")
		return
	}
	if errors.Is(err, store.ErrNotFound) {
		vs = store.ViewSession{
			ID:        newRequestID(),
			TicketID:  ticketID,
			AdminID:   sess.Data.UserID,
			Status:    "pending",
			Mode:      mode,
			CreatedAt: time.Now().UTC(),
		}
		if err := s.store.CreateViewSession(vs); err != nil {
			// A concurrent request may have created one; prefer the existing row.
			existing, lookupErr := s.store.ActiveViewSessionByTicket(ticketID)
			if lookupErr != nil {
				s.logger.Error("create view session", "error", err)
				writeError(w, http.StatusInternalServerError, "internal", "Could not start the view session.")
				return
			}
			vs = existing
		} else {
			_ = s.store.Audit("admin", sess.Data.UserID, "view.requested", "view_session", vs.ID, s.ipHash(r), nil)
		}
	}
	if vs.AdminID != sess.Data.UserID {
		writeError(w, http.StatusForbidden, "forbidden", "The view session belongs to another admin.")
		return
	}

	ice := s.iceConfig()
	s.publishTicket(ticketID)
	writeJSON(w, http.StatusOK, map[string]any{
		"session_id":  vs.ID,
		"mode":        vs.Mode,
		"ice_servers": ice.Servers,
		"force_relay": ice.ForceRelay,
	})
}

func (s *Server) handleViewJoin(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(s.ticketCookieName())
	if err != nil || cookie.Value == "" {
		writeError(w, http.StatusNotFound, "not_found", "No open ticket in this browser.")
		return
	}
	ticket, err := s.tickets.Status(cookie.Value)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "No open ticket in this browser.")
		return
	}
	if ticket.Status != "claimed" {
		writeError(w, http.StatusConflict, "conflict", "The ticket is not in a viewable state.")
		return
	}
	vs, err := s.store.ActiveViewSessionByTicket(ticket.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusConflict, "no_view", "The admin has not started a screen view.")
			return
		}
		s.logger.Error("view join", "error", err)
		writeError(w, http.StatusInternalServerError, "internal", "Could not read the view session.")
		return
	}

	ice := s.iceConfig()
	s.publishTicket(ticket.ID)
	writeJSON(w, http.StatusOK, map[string]any{
		"session_id":  vs.ID,
		"mode":        vs.Mode,
		"ice_servers": ice.Servers,
		"force_relay": ice.ForceRelay,
	})
}

func (s *Server) handleAdminWS(w http.ResponseWriter, r *http.Request) {
	sess, err := s.auth.LoadSession(s.readCookie(r, "remote_admin"), s.ipHash(r), s.uaHash(r))
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Sign in with a passkey.")
		return
	}
	conn, ok := s.acceptWS(w, r, s.cfg.AdminOrigins)
	if !ok {
		return
	}
	s.hub.Run(s.hub.NewClient(conn, view.RoleAdmin, sess.Data.UserID, ""))
}

func (s *Server) handleUserWS(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(s.ticketCookieName())
	if err != nil || cookie.Value == "" {
		writeError(w, http.StatusUnauthorized, "unauthorized", "No ticket in this browser.")
		return
	}
	ticket, err := s.tickets.Status(cookie.Value)
	if err != nil || ticket.Status != "claimed" {
		writeError(w, http.StatusForbidden, "forbidden", "The ticket is not in a viewable state.")
		return
	}
	conn, ok := s.acceptWS(w, r, []string{s.cfg.PublicOrigin})
	if !ok {
		return
	}
	s.hub.Run(s.hub.NewClient(conn, view.RoleUser, "", ticket.ID))
}

func (s *Server) acceptWS(w http.ResponseWriter, r *http.Request, allowedOrigins []string) (*websocket.Conn, bool) {
	origin := r.Header.Get("Origin")
	if origin == "" || !s.checkOrigin(r, allowedOrigins) {
		s.writeOriginError(w, r)
		return nil, false
	}
	// Clear the HTTP server's request deadlines; WebSockets are long-lived.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		OriginPatterns: allowedOrigins,
	})
	if err != nil {
		s.logger.Warn("websocket accept", "error", err)
		return nil, false
	}
	return conn, true
}
