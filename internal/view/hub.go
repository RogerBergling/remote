// Package view owns live WebRTC signaling and chat for view-only sessions.
//
// The hub is deliberately small: one admin and one user per session, no media
// termination, no message history. WebRTC carries the screen; this package
// only relays SDP, ICE, chat, consent, and end events.
package view

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/RogerBergling/remote/internal/store"
)

// Role identifies which side of a session a connection belongs to.
type Role string

const (
	// RoleAdmin is the administrator browser.
	RoleAdmin Role = "admin"
	// RoleUser is the user browser sharing the screen.
	RoleUser Role = "user"
)

// Signal is the JSON envelope exchanged over the WebSocket.
type Signal struct {
	Type      string          `json:"type"`
	SessionID string          `json:"session_id,omitempty"`
	SDP       json.RawMessage `json:"sdp,omitempty"`
	Candidate json.RawMessage `json:"candidate,omitempty"`
	Text      string          `json:"text,omitempty"`
	Reason    string          `json:"reason,omitempty"`
	From      string          `json:"from,omitempty"`
	Status    string          `json:"status,omitempty"`
	Message   string          `json:"message,omitempty"`
}

type session struct {
	id      string
	ticket  string
	adminID string
	mode    string
	admin   *Client
	user    *Client
}

// Hub tracks live view sessions.
type Hub struct {
	store  *store.Store
	logger *slog.Logger

	mu       sync.Mutex
	sessions map[string]*session
	onEnd    func(ticketID string)
}

// New creates a hub.
func New(st *store.Store, logger *slog.Logger) *Hub {
	if logger == nil {
		logger = slog.Default()
	}
	return &Hub{
		store:    st,
		logger:   logger,
		sessions: make(map[string]*session),
	}
}

// SetOnEnd registers a callback for tickets whose live view has ended.
func (h *Hub) SetOnEnd(fn func(ticketID string)) {
	h.mu.Lock()
	h.onEnd = fn
	h.mu.Unlock()
}

func (h *Hub) notifyEnd(ticketID string) {
	if ticketID == "" {
		return
	}
	h.mu.Lock()
	fn := h.onEnd
	h.mu.Unlock()
	if fn != nil {
		fn(ticketID)
	}
}

// Client is one WebSocket connection.
type Client struct {
	hub      *Hub
	conn     *websocket.Conn
	role     Role
	adminID  string
	ticketID string
	writeMu  sync.Mutex
	closeOne sync.Once
	session  string
}

// NewClient wraps an accepted WebSocket.
func (h *Hub) NewClient(conn *websocket.Conn, role Role, adminID, ticketID string) *Client {
	return &Client{hub: h, conn: conn, role: role, adminID: adminID, ticketID: ticketID}
}

// Run reads and dispatches messages until the connection closes.
func (h *Hub) Run(c *Client) {
	defer h.disconnect(c)

	// Only the user sends screen frames. Keep the admin socket's read limit
	// small so it cannot be used to buffer large binary messages.
	limit := int64(64 << 10)
	if c.role == RoleUser {
		limit = 4 << 20
	}
	c.conn.SetReadLimit(limit)
	for {
		typ, data, err := c.conn.Read(context.Background())
		if err != nil {
			return
		}
		switch typ {
		case websocket.MessageText:
			if len(data) > 16<<10 {
				c.send(Signal{Type: "error", Message: "invalid message"})
				continue
			}
			var sig Signal
			if err := json.Unmarshal(data, &sig); err != nil {
				c.send(Signal{Type: "error", Message: "invalid json"})
				continue
			}
			h.handle(c, &sig)
		case websocket.MessageBinary:
			h.handleBinary(c, data)
		default:
			c.send(Signal{Type: "error", Message: "invalid message type"})
		}
	}
}

func (h *Hub) handle(c *Client, sig *Signal) {
	switch sig.Type {
	case "join":
		h.join(c, sig.SessionID)
	case "offer":
		if c.role != RoleAdmin || h.sessionMode(c.session) != "webrtc" {
			c.send(Signal{Type: "error", Message: "offer is not valid for this session"})
			return
		}
		h.relay(c, RoleUser, sig)
	case "answer":
		if c.role != RoleUser || h.sessionMode(c.session) != "webrtc" {
			c.send(Signal{Type: "error", Message: "answer is not valid for this session"})
			return
		}
		h.relay(c, RoleAdmin, sig)
	case "ice":
		if h.sessionMode(c.session) != "webrtc" {
			c.send(Signal{Type: "error", Message: "ice is not valid for this session"})
			return
		}
		h.relay(c, opposite(c.role), sig)
	case "chat":
		text := strings.TrimSpace(sig.Text)
		if text == "" || len(text) > 2000 {
			c.send(Signal{Type: "error", Message: "chat text must be 1-2000 characters"})
			return
		}
		h.relay(c, opposite(c.role), &Signal{Type: "chat", Text: text, From: string(c.role)})
	case "end":
		h.EndSession(c.session, string(c.role), sig.Reason)
	default:
		c.send(Signal{Type: "error", Message: "unknown message type"})
	}
}

func (h *Hub) join(c *Client, sessionID string) {
	if sessionID == "" {
		c.send(Signal{Type: "error", Message: "missing session"})
		return
	}
	if c.session != "" {
		c.send(Signal{Type: "error", Message: "already joined"})
		return
	}

	vs, err := h.store.ViewSessionByID(sessionID)
	if err != nil || (vs.Status != "pending" && vs.Status != "active") {
		c.send(Signal{Type: "error", Message: "session is not available"})
		return
	}
	if c.role == RoleAdmin && vs.AdminID != c.adminID {
		c.send(Signal{Type: "error", Message: "session does not belong to this admin"})
		return
	}
	if c.role == RoleUser && vs.TicketID != c.ticketID {
		c.send(Signal{Type: "error", Message: "session does not belong to this ticket"})
		return
	}

	h.mu.Lock()
	s := h.sessions[sessionID]
	if s == nil {
		mode := vs.Mode
		if mode == "" {
			mode = "webrtc"
		}
		s = &session{id: sessionID, ticket: vs.TicketID, adminID: vs.AdminID, mode: mode}
		h.sessions[sessionID] = s
	}
	if c.role == RoleAdmin {
		if s.admin != nil && s.admin != c {
			h.mu.Unlock()
			c.send(Signal{Type: "error", Message: "admin already connected"})
			return
		}
		s.admin = c
	} else {
		if s.user != nil && s.user != c {
			h.mu.Unlock()
			c.send(Signal{Type: "error", Message: "user already connected"})
			return
		}
		s.user = c
	}
	c.session = sessionID
	admin, user := s.admin, s.user
	h.mu.Unlock()

	if c.role == RoleUser {
		started, err := h.store.StartViewSession(sessionID, time.Now().UTC())
		if err != nil {
			h.logger.Error("start view session", "error", err)
		} else if started {
			_ = h.store.Audit("user", c.ticketID, "view.started", "view_session", sessionID, "", nil)
		}
	}

	status := "active"
	if user == nil {
		status = "pending"
	}
	c.send(Signal{Type: "state", SessionID: sessionID, Status: status})

	if admin != nil && user != nil {
		admin.send(Signal{Type: "peer_ready", SessionID: sessionID})
		user.send(Signal{Type: "peer_ready", SessionID: sessionID})
	}
}

func (h *Hub) sessionMode(sessionID string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.sessions[sessionID]
	if s == nil {
		return ""
	}
	return s.mode
}

// handleBinary relays a screen frame from the user to the admin. It only works
// for relay-mode sessions and never stores the frame.
func (h *Hub) handleBinary(c *Client, data []byte) {
	if c.role != RoleUser || len(data) == 0 || len(data) > 2<<20 {
		return
	}
	h.mu.Lock()
	s := h.sessions[c.session]
	var target *Client
	if s != nil && s.mode == "relay" {
		target = s.admin
	}
	h.mu.Unlock()
	if target == nil {
		return
	}
	target.sendBinary(data)
}

func (h *Hub) relay(c *Client, to Role, sig *Signal) {
	if c.session == "" {
		c.send(Signal{Type: "error", Message: "join a session first"})
		return
	}

	h.mu.Lock()
	s := h.sessions[c.session]
	var target *Client
	if s != nil {
		if to == RoleAdmin {
			target = s.admin
		} else {
			target = s.user
		}
	}
	h.mu.Unlock()

	if target == nil {
		c.send(Signal{Type: "error", Message: "peer is not connected"})
		return
	}
	out := *sig
	out.SessionID = c.session
	out.From = string(c.role)
	target.send(out)
}

// EndSession ends a live session, notifies both peers, and closes their
// WebSockets.
func (h *Hub) EndSession(sessionID, by, reason string) {
	if sessionID == "" {
		return
	}
	h.mu.Lock()
	s := h.sessions[sessionID]
	ticketID := ""
	if s != nil {
		ticketID = s.ticket
	}
	delete(h.sessions, sessionID)
	h.mu.Unlock()

	now := time.Now().UTC()
	if _, err := h.store.EndViewSession(sessionID, by, now); err != nil {
		h.logger.Error("end view session", "error", err)
	}
	_ = h.store.Audit(by, "", "view.ended", "view_session", sessionID, "", map[string]string{"reason": reason})

	msg := Signal{Type: "ended", SessionID: sessionID, Reason: reason, From: by}
	if s != nil {
		if s.admin != nil {
			s.admin.send(msg)
			s.admin.close()
		}
		if s.user != nil {
			s.user.send(msg)
			s.user.close()
		}
	}
	h.notifyEnd(ticketID)
}

// EndTicket ends any live session for a ticket.
func (h *Hub) EndTicket(ticketID, by string) {
	h.mu.Lock()
	var ids []string
	for id, s := range h.sessions {
		if s.ticket == ticketID {
			ids = append(ids, id)
		}
	}
	h.mu.Unlock()
	for _, id := range ids {
		h.EndSession(id, by, "ticket_closed")
	}
	_, _ = h.store.EndViewSessionsForTicket(ticketID, by, time.Now().UTC())
}

func (h *Hub) disconnect(c *Client) {
	h.mu.Lock()
	sessionID := c.session
	s := h.sessions[sessionID]
	var other *Client
	ticketID := ""
	if s != nil {
		ticketID = s.ticket
		delete(h.sessions, sessionID)
		if c.role == RoleAdmin {
			other = s.user
		} else {
			other = s.admin
		}
	}
	h.mu.Unlock()

	if s != nil {
		_, _ = h.store.EndViewSession(sessionID, string(c.role), time.Now().UTC())
		_ = h.store.Audit(string(c.role), "", "view.disconnected", "view_session", sessionID, "", nil)
		if other != nil {
			other.send(Signal{Type: "ended", SessionID: sessionID, Reason: "peer_disconnected", From: string(c.role)})
			other.close()
		}
	}
	c.close()
	h.notifyEnd(ticketID)
}

func (c *Client) send(sig Signal) {
	data, err := json.Marshal(sig)
	if err != nil {
		return
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = c.conn.Write(ctx, websocket.MessageText, data)
}

func (c *Client) sendBinary(data []byte) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = c.conn.Write(ctx, websocket.MessageBinary, data)
}

func (c *Client) close() {
	c.closeOne.Do(func() {
		_ = c.conn.Close(websocket.StatusNormalClosure, "")
	})
}

func opposite(role Role) Role {
	if role == RoleAdmin {
		return RoleUser
	}
	return RoleAdmin
}

// ErrNoSession is returned by callers that need a live session but find none.
var ErrNoSession = errors.New("no active view session")
