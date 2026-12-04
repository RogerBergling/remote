// Package tickets implements the public support ticket lifecycle.
package tickets

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/RogerBergling/remote/internal/store"
)

var (
	// ErrInvalid means the input failed validation.
	ErrInvalid = errors.New("invalid ticket")
	// ErrNotFound means the ticket does not exist or the secret is wrong.
	ErrNotFound = errors.New("ticket not found")
	// ErrRateLimited means the client must wait before creating another ticket.
	ErrRateLimited = errors.New("rate limited")
	// ErrQueueFull means the global queue cap is reached.
	ErrQueueFull = errors.New("queue full")
	// ErrConflict means the ticket is no longer in a claimable state.
	ErrConflict = errors.New("ticket conflict")
	// ErrMessageRate means messages are being sent too quickly.
	ErrMessageRate = errors.New("message rate limited")
)

const (
	waitingTTL = 15 * time.Minute
	claimedTTL = 60 * time.Minute
	perIPOpen  = 3
	globalOpen = 20
	perIPEvery = 30 * time.Second
)

// ClientDetails is the best-effort browser and connection information attached
// to a new ticket. IP and UserAgent are supplied by the server; Info comes from
// the public page.
type ClientDetails struct {
	IP        string
	UserAgent string
	Info      map[string]any
}

// Service owns ticket creation, rate limits, and state changes.
type Service struct {
	store     *store.Store
	logger    *slog.Logger
	ticketKey []byte

	mu         sync.Mutex
	lastCreate map[string]time.Time

	messageMu   sync.Mutex
	lastMessage map[string]time.Time
}

// New builds a ticket service. ticketKey keys the secret hashes; it may be nil
// in tests.
func New(st *store.Store, logger *slog.Logger, ticketKey []byte) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{
		store:       st,
		logger:      logger,
		ticketKey:   ticketKey,
		lastCreate:  make(map[string]time.Time),
		lastMessage: make(map[string]time.Time),
	}
}

// Create validates and stores a new ticket. It returns the ticket and the
// raw secret that belongs in the user's HttpOnly cookie.
func (s *Service) Create(displayName, issue, ipHash string) (*store.Ticket, string, error) {
	return s.CreateWithClient(displayName, issue, ipHash, ClientDetails{})
}

// CreateWithClient is Create plus the browser/connection details collected for
// the admin. The details are bounded and never shown on the public page.
func (s *Service) CreateWithClient(displayName, issue, ipHash string, client ClientDetails) (*store.Ticket, string, error) {
	displayName = strings.TrimSpace(displayName)
	issue = strings.TrimSpace(issue)
	if displayName == "" || len(displayName) > 80 {
		return nil, "", fmt.Errorf("%w: display name must be 1-80 characters", ErrInvalid)
	}
	if issue == "" || len(issue) > 2000 {
		return nil, "", fmt.Errorf("%w: issue must be 1-2000 characters", ErrInvalid)
	}

	clientInfo := "{}"
	if len(client.Info) > 0 {
		blob, err := json.Marshal(client.Info)
		if err != nil {
			return nil, "", fmt.Errorf("%w: invalid client info", ErrInvalid)
		}
		if len(blob) > 16<<10 {
			return nil, "", fmt.Errorf("%w: client info is too large", ErrInvalid)
		}
		clientInfo = string(blob)
	}

	if err := s.store.ExpireTickets(time.Now().UTC()); err != nil {
		return nil, "", err
	}
	open, err := s.store.CountOpenTickets()
	if err != nil {
		return nil, "", err
	}
	if open >= globalOpen {
		return nil, "", ErrQueueFull
	}
	byIP, err := s.store.CountOpenTicketsByIP(ipHash)
	if err != nil {
		return nil, "", err
	}
	if byIP >= perIPOpen {
		return nil, "", ErrRateLimited
	}
	if !s.allowCreate(ipHash) {
		return nil, "", ErrRateLimited
	}

	now := time.Now().UTC()
	for attempt := 0; attempt < 5; attempt++ {
		ref := newRef()
		id := hex.EncodeToString(randomBytes(32))
		secret := base64.RawURLEncoding.EncodeToString(randomBytes(32))
		ticket := &store.Ticket{
			ID:              id,
			PublicRef:       ref,
			DisplayName:     displayName,
			Issue:           issue,
			Status:          "waiting",
			CreatedAt:       now,
			ExpiresAt:       now.Add(waitingTTL),
			IPHash:          ipHash,
			ClientIP:        client.IP,
			ClientUserAgent: client.UserAgent,
			ClientInfo:      clientInfo,
		}
		err := s.store.CreateTicketWithSecret(*ticket, s.hashSecret(secret))
		if err != nil {
			if isUniqueViolation(err) {
				continue
			}
			return nil, "", err
		}
		s.markCreated(ipHash)
		_ = s.store.TicketEvent(ticket.ID, "created", "user", "", now, nil)
		_ = s.store.Audit("user", "", "ticket.created", "ticket", ticket.ID, ipHash,
			map[string]string{"reference": ref})
		return ticket, secret, nil
	}
	return nil, "", errors.New("could not allocate a unique ticket reference")
}

// Status returns a ticket by its raw secret.
func (s *Service) Status(secret string) (*store.Ticket, error) {
	if secret == "" {
		return nil, ErrNotFound
	}
	if err := s.store.ExpireTickets(time.Now().UTC()); err != nil {
		return nil, err
	}
	t, err := s.store.TicketBySecretHash(s.hashSecret(secret))
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrNotFound
	}
	return &t, err
}

// Queue returns open tickets.
// Queue returns open tickets only: waiting or claimed. Closed, expired, and
// spam tickets never appear in the admin queue.
func (s *Service) Queue() ([]store.Ticket, error) {
	if err := s.store.ExpireTickets(time.Now().UTC()); err != nil {
		return nil, err
	}
	return s.store.TicketsByStatus("waiting", "claimed")
}

// History returns non-open tickets for the admin history tab, newest first.
func (s *Service) History(limit int) ([]store.Ticket, error) {
	if err := s.store.ExpireTickets(time.Now().UTC()); err != nil {
		return nil, err
	}
	return s.store.RecentTicketsByStatus([]string{"closed", "expired", "spam", "deleted"}, limit)
}

// Claim moves a ticket to claimed and extends its lifetime.
func (s *Service) Claim(ticketID, adminID string) error {
	now := time.Now().UTC()
	ok, err := s.store.ClaimTicket(ticketID, adminID, now, now.Add(claimedTTL))
	if err != nil {
		return err
	}
	if !ok {
		return ErrConflict
	}
	_ = s.store.TicketEvent(ticketID, "claimed", "admin", adminID, now, nil)
	_ = s.store.Audit("admin", adminID, "ticket.claimed", "ticket", ticketID, "", nil)
	return nil
}

// Close closes a ticket.
func (s *Service) Close(ticketID, actorType, actorID string) error {
	now := time.Now().UTC()
	ok, err := s.store.CloseTicket(ticketID, now)
	if err != nil {
		return err
	}
	if !ok {
		return ErrConflict
	}
	_ = s.store.TicketEvent(ticketID, "closed", actorType, actorID, now, nil)
	_ = s.store.Audit(actorType, actorID, "ticket.closed", "ticket", ticketID, "", nil)
	return nil
}

// MarkSpam hides a ticket from the queue and marks it as spam.
func (s *Service) MarkSpam(ticketID, adminID string) error {
	now := time.Now().UTC()
	ok, err := s.store.MarkTicketSpam(ticketID, now)
	if err != nil {
		return err
	}
	if !ok {
		return ErrConflict
	}
	_ = s.store.TicketEvent(ticketID, "spam", "admin", adminID, now, nil)
	_ = s.store.Audit("admin", adminID, "ticket.spam", "ticket", ticketID, "", nil)
	return nil
}

// Delete hides a ticket from public access while retaining it in admin history.
func (s *Service) Delete(ticketID, adminID string) error {
	now := time.Now().UTC()
	ok, err := s.store.MarkTicketDeleted(ticketID, now)
	if err != nil {
		return err
	}
	if !ok {
		return ErrNotFound
	}
	_ = s.store.TicketEvent(ticketID, "deleted", "admin", adminID, now, nil)
	_ = s.store.Audit("admin", adminID, "ticket.deleted", "ticket", ticketID, "", nil)
	return nil
}

// AddUserMessage appends a chat message from the ticket holder.
func (s *Service) AddUserMessage(secret, body string) (*store.TicketMessage, error) {
	ticket, err := s.Status(secret)
	if err != nil {
		return nil, err
	}
	if ticket.Status != "waiting" && ticket.Status != "claimed" {
		return nil, ErrConflict
	}
	if !s.allowMessage(ticket.ID) {
		return nil, ErrMessageRate
	}
	return s.addMessage(ticket.ID, "user", body)
}

// UserMessages returns messages for the ticket holder while the ticket is
// still open. Closed/expired/spam/deleted history is admin-only.
func (s *Service) UserMessages(secret string, after time.Time) ([]store.TicketMessage, error) {
	ticket, err := s.Status(secret)
	if err != nil {
		return nil, err
	}
	if ticket.Status != "waiting" && ticket.Status != "claimed" {
		return nil, ErrNotFound
	}
	return s.store.TicketMessages(ticket.ID, after)
}

// AddAdminMessage appends a chat message from the admin.
func (s *Service) AddAdminMessage(ticketID, adminID, body string) (*store.TicketMessage, error) {
	ticket, err := s.store.TicketByID(ticketID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if ticket.Status != "waiting" && ticket.Status != "claimed" {
		return nil, ErrConflict
	}
	msg, err := s.addMessage(ticketID, "admin", body)
	if err != nil {
		return nil, err
	}
	_ = s.store.Audit("admin", adminID, "ticket.message", "ticket", ticketID, "", nil)
	return msg, nil
}

// AdminMessages returns messages for the admin.
func (s *Service) AdminMessages(ticketID string, after time.Time) ([]store.TicketMessage, error) {
	return s.store.TicketMessages(ticketID, after)
}

func (s *Service) addMessage(ticketID, sender, body string) (*store.TicketMessage, error) {
	body = strings.TrimSpace(body)
	if body == "" || len(body) > 2000 {
		return nil, fmt.Errorf("%w: message must be 1-2000 characters", ErrInvalid)
	}
	msg := &store.TicketMessage{
		ID:        hex.EncodeToString(randomBytes(16)),
		TicketID:  ticketID,
		Sender:    sender,
		Body:      body,
		CreatedAt: time.Now().UTC(),
	}
	if err := s.store.AddTicketMessage(*msg); err != nil {
		return nil, err
	}
	return msg, nil
}

func (s *Service) allowMessage(ticketID string) bool {
	s.messageMu.Lock()
	defer s.messageMu.Unlock()
	last, ok := s.lastMessage[ticketID]
	if ok && time.Since(last) < 2*time.Second {
		return false
	}
	if len(s.lastMessage) > 5000 {
		cutoff := time.Now().Add(-time.Minute)
		for key, at := range s.lastMessage {
			if at.Before(cutoff) {
				delete(s.lastMessage, key)
			}
		}
	}
	s.lastMessage[ticketID] = time.Now()
	return true
}

func (s *Service) allowCreate(ipHash string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	last, ok := s.lastCreate[ipHash]
	return !ok || time.Since(last) >= perIPEvery
}

func (s *Service) markCreated(ipHash string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.lastCreate) > 5000 {
		cutoff := time.Now().Add(-perIPEvery)
		for key, at := range s.lastCreate {
			if at.Before(cutoff) {
				delete(s.lastCreate, key)
			}
		}
	}
	s.lastCreate[ipHash] = time.Now()
}

func (s *Service) hashSecret(raw string) string {
	mac := hmac.New(sha256.New, s.ticketKey)
	_, _ = mac.Write([]byte(raw))
	return hex.EncodeToString(mac.Sum(nil))
}

func newRef() string {
	raw := randomBytes(5)
	encoded := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	if len(encoded) < 6 {
		return "R-000000"
	}
	return "R-" + encoded[:6]
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return b
}

func isUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique") || strings.Contains(msg, "constraint")
}
