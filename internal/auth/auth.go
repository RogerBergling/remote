// Package auth implements passkey registration and login for the single admin.
package auth

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/RogerBergling/remote/internal/config"
	"github.com/RogerBergling/remote/internal/store"
)

var (
	// ErrUnauthorized means the session is missing, expired, or revoked.
	ErrUnauthorized = errors.New("unauthorized")
	// ErrInvalidLogin is returned for unknown users and failed assertions.
	ErrInvalidLogin = errors.New("invalid login")
	// ErrBootstrapUnavailable means an admin already exists or the token is bad.
	ErrBootstrapUnavailable = errors.New("bootstrap unavailable")
	// ErrStepUpRequired means a fresh assertion is required for this action.
	ErrStepUpRequired = errors.New("step-up required")
	// ErrRateLimited means too many failed password attempts.
	ErrRateLimited = errors.New("too many attempts")
	// ErrPasswordPolicy means the password does not meet the minimum policy.
	ErrPasswordPolicy = errors.New("password policy")
)

const (
	challengeTTL = 5 * time.Minute
	sessionTTL   = 12 * time.Hour
	idleTTL      = 30 * time.Minute
	stepUpTTL    = 5 * time.Minute
)

var usernameRE = regexp.MustCompile(`^[A-Za-z0-9._-]{3,64}$`)

// User implements webauthn.User.
type User struct {
	ID          []byte
	Username    string
	DisplayName string
	Credentials []webauthn.Credential
}

// WebAuthnID returns the stable user handle.
func (u *User) WebAuthnID() []byte { return u.ID }

// WebAuthnName returns the username.
func (u *User) WebAuthnName() string { return u.Username }

// WebAuthnDisplayName returns the display name.
func (u *User) WebAuthnDisplayName() string { return u.DisplayName }

// WebAuthnCredentials returns the user's credentials.
func (u *User) WebAuthnCredentials() []webauthn.Credential { return u.Credentials }

// Session is an authenticated admin session and its user.
type Session struct {
	RawToken  string
	CSRFToken string
	Data      store.Session
	User      *User
}

// Service owns the WebAuthn configuration and session lifecycle.
type Service struct {
	store    *store.Store
	cfg      *config.Config
	logger   *slog.Logger
	byOrigin map[string]*webauthn.WebAuthn
	only     *webauthn.WebAuthn
	onlyOrig string

	dummyHash string
	failMu    sync.Mutex
	failures  map[string][]time.Time
}

// New builds a WebAuthn service for every configured admin RP ID.
func New(st *store.Store, cfg *config.Config, logger *slog.Logger) (*Service, error) {
	if logger == nil {
		logger = slog.Default()
	}
	s := &Service{
		store:    st,
		cfg:      cfg,
		logger:   logger,
		byOrigin: make(map[string]*webauthn.WebAuthn),
		failures: make(map[string][]time.Time),
	}
	dummyHash, err := HashPassword("dummy-password-for-timing-only")
	if err != nil {
		return nil, err
	}
	s.dummyHash = dummyHash

	groups := make(map[string][]string)
	for _, origin := range cfg.AdminOrigins {
		u, err := url.Parse(origin)
		if err != nil {
			return nil, err
		}
		rpID := matchingRPID(u.Hostname(), cfg.WebAuthnRPIDs)
		if rpID == "" {
			return nil, fmt.Errorf("no RP ID matches admin origin %s", origin)
		}
		groups[rpID] = append(groups[rpID], origin)
	}

	for rpID, origins := range groups {
		w, err := webauthn.New(&webauthn.Config{
			RPDisplayName: cfg.RPDisplayName,
			RPID:          rpID,
			RPOrigins:     origins,
			AuthenticatorSelection: protocol.AuthenticatorSelection{
				UserVerification:   protocol.VerificationRequired,
				ResidentKey:        protocol.ResidentKeyRequirementRequired,
				RequireResidentKey: boolPtr(true),
			},
		})
		if err != nil {
			return nil, fmt.Errorf("webauthn config for %s: %w", rpID, err)
		}
		for _, origin := range origins {
			s.byOrigin[origin] = w
		}
	}

	if len(s.byOrigin) == 1 {
		for origin, w := range s.byOrigin {
			s.only = w
			s.onlyOrig = origin
		}
	}
	return s, nil
}

func matchingRPID(host string, rpIDs []string) string {
	for _, rp := range rpIDs {
		if host == rp || strings.HasSuffix(host, "."+rp) {
			return rp
		}
	}
	return ""
}

func (s *Service) webAuthnFor(r *http.Request) (*webauthn.WebAuthn, string, error) {
	if origin := r.Header.Get("Origin"); origin != "" {
		if w, ok := s.byOrigin[origin]; ok {
			return w, origin, nil
		}
	}
	host := r.Header.Get("X-Forwarded-Host")
	if host == "" {
		host = r.Host
	}
	scheme := "https"
	if r.TLS == nil {
		if isLocalHost(host) || r.Header.Get("X-Forwarded-Proto") == "http" {
			scheme = "http"
		}
	}
	origin := scheme + "://" + host
	if w, ok := s.byOrigin[origin]; ok {
		return w, origin, nil
	}
	if s.only != nil {
		return s.only, s.onlyOrig, nil
	}
	return nil, "", fmt.Errorf("origin %q is not a configured admin origin", origin)
}

func isLocalHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	switch strings.ToLower(host) {
	case "localhost", "127.0.0.1", "::1":
		return true
	default:
		return false
	}
}

// BeginBootstrap starts first-run registration.
func (s *Service) BeginBootstrap(token, username, displayName string, r *http.Request) (*protocol.CredentialCreation, string, error) {
	username = strings.TrimSpace(username)
	displayName = strings.TrimSpace(displayName)
	if !usernameRE.MatchString(username) {
		return nil, "", errors.New("username must be 3-64 characters: letters, numbers, dot, underscore, hyphen")
	}
	if displayName == "" || len(displayName) > 100 {
		return nil, "", errors.New("display name must be 1-100 characters")
	}
	hasAdmin, err := s.store.HasAdmin()
	if err != nil {
		return nil, "", err
	}
	if hasAdmin {
		return nil, "", ErrBootstrapUnavailable
	}
	if err := s.store.ValidateBootstrapToken(token); err != nil {
		return nil, "", ErrBootstrapUnavailable
	}
	w, origin, err := s.webAuthnFor(r)
	if err != nil {
		return nil, "", err
	}

	userID := randomBytes(32)
	user := &User{ID: userID, Username: username, DisplayName: displayName}
	creation, sessionData, err := w.BeginRegistration(user,
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithExtensions(webauthn.WithExtensionCredProps()),
		webauthn.WithRegistrationOrigin(origin),
	)
	if err != nil {
		return nil, "", err
	}

	challengeID := randomHex(32)
	err = s.store.CreateChallenge(store.Challenge{
		ID:          challengeID,
		Kind:        "bootstrap",
		UserID:      hex.EncodeToString(userID),
		Username:    username,
		DisplayName: displayName,
		TokenHash:   store.HashToken(token),
		SessionData: *sessionData,
		CreatedAt:   time.Now().UTC(),
		ExpiresAt:   time.Now().UTC().Add(challengeTTL),
	})
	if err != nil {
		return nil, "", err
	}
	return creation, challengeID, nil
}

// FinishBootstrap completes first-run registration and returns a session.
func (s *Service) FinishBootstrap(challengeID string, r *http.Request, ipHash, uaHash string) (*Session, error) {
	c, err := s.store.TakeChallenge(challengeID)
	if err != nil {
		return nil, ErrBootstrapUnavailable
	}
	if c.Kind != "bootstrap" || time.Now().After(c.ExpiresAt) {
		return nil, ErrBootstrapUnavailable
	}
	hasAdmin, err := s.store.HasAdmin()
	if err != nil || hasAdmin {
		return nil, ErrBootstrapUnavailable
	}
	w, _, err := s.webAuthnFor(r)
	if err != nil {
		return nil, err
	}
	userID, err := hex.DecodeString(c.UserID)
	if err != nil {
		return nil, ErrBootstrapUnavailable
	}
	user := &User{ID: userID, Username: c.Username, DisplayName: c.DisplayName}
	cred, err := w.FinishRegistration(user, c.SessionData, r)
	if err != nil {
		s.logger.Warn("bootstrap registration failed", "error", err)
		return nil, ErrBootstrapUnavailable
	}
	now := time.Now().UTC()
	admin := store.Admin{
		ID:          c.UserID,
		Username:    c.Username,
		DisplayName: c.DisplayName,
		CreatedAt:   now,
	}
	record := store.CredentialRecord{
		ID:         base64.RawURLEncoding.EncodeToString(cred.ID),
		UserID:     c.UserID,
		Label:      "Initial passkey",
		Credential: *cred,
		CreatedAt:  now,
		LastUsedAt: now,
	}
	if err := s.store.CreateAdminWithCredential(admin, record); err != nil {
		return nil, err
	}
	if err := s.store.ConsumeBootstrapTokenHash(c.TokenHash); err != nil {
		s.logger.Warn("consume bootstrap token", "error", err)
	}
	session, err := s.newSession(user, ipHash, uaHash)
	if err != nil {
		return nil, err
	}
	_ = s.store.Audit("admin", admin.ID, "auth.bootstrap", "admin", admin.ID, ipHash,
		map[string]string{"username": admin.Username})
	return session, nil
}

// BeginLogin starts a username-first passkey login.
func (s *Service) BeginLogin(username string, r *http.Request) (*protocol.CredentialAssertion, string, error) {
	admin, err := s.store.AdminByUsername(strings.TrimSpace(username))
	if err != nil {
		return nil, "", ErrInvalidLogin
	}
	user, err := s.loadUser(admin)
	if err != nil {
		return nil, "", ErrInvalidLogin
	}
	w, origin, err := s.webAuthnFor(r)
	if err != nil {
		return nil, "", err
	}
	assertion, sessionData, err := w.BeginLogin(user,
		webauthn.WithUserVerification(protocol.VerificationRequired),
		webauthn.WithLoginOrigin(origin),
	)
	if err != nil {
		return nil, "", err
	}
	challengeID := randomHex(32)
	err = s.store.CreateChallenge(store.Challenge{
		ID:          challengeID,
		Kind:        "login",
		UserID:      admin.ID,
		SessionData: *sessionData,
		CreatedAt:   time.Now().UTC(),
		ExpiresAt:   time.Now().UTC().Add(challengeTTL),
	})
	if err != nil {
		return nil, "", err
	}
	return assertion, challengeID, nil
}

// FinishLogin completes a login and returns a session.
func (s *Service) FinishLogin(challengeID string, r *http.Request, ipHash, uaHash string) (*Session, error) {
	c, err := s.store.TakeChallenge(challengeID)
	if err != nil || c.Kind != "login" || time.Now().After(c.ExpiresAt) {
		return nil, ErrInvalidLogin
	}
	admin, err := s.store.AdminByID(c.UserID)
	if err != nil {
		return nil, ErrInvalidLogin
	}
	user, err := s.loadUser(admin)
	if err != nil {
		return nil, ErrInvalidLogin
	}
	w, _, err := s.webAuthnFor(r)
	if err != nil {
		return nil, err
	}
	cred, err := w.FinishLogin(user, c.SessionData, r)
	if err != nil {
		s.logger.Warn("login assertion failed", "error", err)
		return nil, ErrInvalidLogin
	}
	if err := s.store.UpdateCredential(admin.ID, *cred, time.Now().UTC()); err != nil {
		return nil, err
	}
	session, err := s.newSession(user, ipHash, uaHash)
	if err != nil {
		return nil, err
	}
	_ = s.store.Audit("admin", admin.ID, "auth.login", "admin", admin.ID, ipHash, nil)
	return session, nil
}

// BeginStepUp starts a fresh assertion for a sensitive action.
func (s *Service) BeginStepUp(sess *Session, r *http.Request) (*protocol.CredentialAssertion, string, error) {
	admin, err := s.store.AdminByID(sess.Data.UserID)
	if err != nil {
		return nil, "", ErrUnauthorized
	}
	user, err := s.loadUser(admin)
	if err != nil {
		return nil, "", ErrUnauthorized
	}
	w, origin, err := s.webAuthnFor(r)
	if err != nil {
		return nil, "", err
	}
	assertion, sessionData, err := w.BeginLogin(user,
		webauthn.WithUserVerification(protocol.VerificationRequired),
		webauthn.WithLoginOrigin(origin),
	)
	if err != nil {
		return nil, "", err
	}
	challengeID := randomHex(32)
	err = s.store.CreateChallenge(store.Challenge{
		ID:          challengeID,
		Kind:        "stepup",
		UserID:      admin.ID,
		SessionHash: sess.Data.IDHash,
		SessionData: *sessionData,
		CreatedAt:   time.Now().UTC(),
		ExpiresAt:   time.Now().UTC().Add(challengeTTL),
	})
	if err != nil {
		return nil, "", err
	}
	return assertion, challengeID, nil
}

// FinishStepUp completes a fresh assertion and marks the session verified.
func (s *Service) FinishStepUp(challengeID string, r *http.Request) error {
	c, err := s.store.TakeChallenge(challengeID)
	if err != nil || c.Kind != "stepup" || time.Now().After(c.ExpiresAt) {
		return ErrInvalidLogin
	}
	sess, err := s.store.SessionByHash(c.SessionHash)
	if err != nil || sess.RevokedAt != nil || time.Now().After(sess.ExpiresAt) {
		return ErrUnauthorized
	}
	admin, err := s.store.AdminByID(sess.UserID)
	if err != nil {
		return ErrUnauthorized
	}
	user, err := s.loadUser(admin)
	if err != nil {
		return ErrUnauthorized
	}
	w, _, err := s.webAuthnFor(r)
	if err != nil {
		return err
	}
	cred, err := w.FinishLogin(user, c.SessionData, r)
	if err != nil {
		return ErrInvalidLogin
	}
	if err := s.store.UpdateCredential(admin.ID, *cred, time.Now().UTC()); err != nil {
		return err
	}
	if err := s.store.SetStepUp(sess.IDHash, time.Now().UTC()); err != nil {
		return err
	}
	_ = s.store.Audit("admin", admin.ID, "auth.stepup", "admin", admin.ID, "", nil)
	return nil
}

// BeginAddPasskey starts registration for an additional passkey.
func (s *Service) BeginAddPasskey(sess *Session, r *http.Request) (*protocol.CredentialCreation, string, error) {
	if !sess.StepUpFresh() {
		return nil, "", ErrStepUpRequired
	}
	admin, err := s.store.AdminByID(sess.Data.UserID)
	if err != nil {
		return nil, "", ErrUnauthorized
	}
	user, err := s.loadUser(admin)
	if err != nil {
		return nil, "", ErrUnauthorized
	}
	w, origin, err := s.webAuthnFor(r)
	if err != nil {
		return nil, "", err
	}
	creation, sessionData, err := w.BeginRegistration(user,
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithExtensions(webauthn.WithExtensionCredProps()),
		webauthn.WithExclusions(webauthn.Credentials(user.Credentials).CredentialDescriptors()),
		webauthn.WithRegistrationOrigin(origin),
	)
	if err != nil {
		return nil, "", err
	}
	challengeID := randomHex(32)
	err = s.store.CreateChallenge(store.Challenge{
		ID:          challengeID,
		Kind:        "add_passkey",
		UserID:      admin.ID,
		SessionHash: sess.Data.IDHash,
		SessionData: *sessionData,
		CreatedAt:   time.Now().UTC(),
		ExpiresAt:   time.Now().UTC().Add(challengeTTL),
	})
	if err != nil {
		return nil, "", err
	}
	return creation, challengeID, nil
}

// FinishAddPasskey stores the new credential.
func (s *Service) FinishAddPasskey(challengeID string, r *http.Request) error {
	c, err := s.store.TakeChallenge(challengeID)
	if err != nil || c.Kind != "add_passkey" || time.Now().After(c.ExpiresAt) {
		return ErrInvalidLogin
	}
	sess, err := s.store.SessionByHash(c.SessionHash)
	if err != nil || sess.RevokedAt != nil || time.Now().After(sess.ExpiresAt) {
		return ErrUnauthorized
	}
	if time.Since(sess.StepUpAt) > stepUpTTL {
		return ErrStepUpRequired
	}
	admin, err := s.store.AdminByID(c.UserID)
	if err != nil {
		return ErrUnauthorized
	}
	user, err := s.loadUser(admin)
	if err != nil {
		return ErrUnauthorized
	}
	w, _, err := s.webAuthnFor(r)
	if err != nil {
		return err
	}
	cred, err := w.FinishRegistration(user, c.SessionData, r)
	if err != nil {
		return ErrInvalidLogin
	}
	now := time.Now().UTC()
	if err := s.store.AddCredential(store.CredentialRecord{
		ID:         base64.RawURLEncoding.EncodeToString(cred.ID),
		UserID:     admin.ID,
		Label:      "Passkey",
		Credential: *cred,
		CreatedAt:  now,
		LastUsedAt: now,
	}); err != nil {
		return err
	}
	_ = s.store.Audit("admin", admin.ID, "auth.passkey_added", "admin", admin.ID, "", nil)
	return nil
}

// NewSession creates a session and returns the raw cookie token.
func (s *Service) NewSession(user *User, ipHash, uaHash string) (*Session, error) {
	return s.newSession(user, ipHash, uaHash)
}

func (s *Service) newSession(user *User, ipHash, uaHash string) (*Session, error) {
	raw := base64.RawURLEncoding.EncodeToString(randomBytes(32))
	csrf := base64.RawURLEncoding.EncodeToString(randomBytes(32))
	now := time.Now().UTC()
	data := store.Session{
		IDHash:     store.HashToken(raw),
		UserID:     hex.EncodeToString(user.ID),
		CSRFToken:  csrf,
		IPHash:     ipHash,
		UAHash:     uaHash,
		CreatedAt:  now,
		LastSeenAt: now,
		ExpiresAt:  now.Add(sessionTTL),
	}
	if err := s.store.CreateSession(data); err != nil {
		return nil, err
	}
	return &Session{RawToken: raw, CSRFToken: csrf, Data: data, User: user}, nil
}

// LoadSession validates a raw session token.
func (s *Service) LoadSession(raw, ipHash, uaHash string) (*Session, error) {
	if raw == "" {
		return nil, ErrUnauthorized
	}
	data, err := s.store.SessionByHash(store.HashToken(raw))
	if err != nil {
		return nil, ErrUnauthorized
	}
	now := time.Now().UTC()
	if data.RevokedAt != nil || now.After(data.ExpiresAt) || now.Sub(data.LastSeenAt) > idleTTL {
		return nil, ErrUnauthorized
	}
	admin, err := s.store.AdminByID(data.UserID)
	if err != nil {
		return nil, ErrUnauthorized
	}
	user, err := s.loadUser(admin)
	if err != nil {
		return nil, ErrUnauthorized
	}
	_ = s.store.TouchSession(data.IDHash, now)
	data.LastSeenAt = now
	return &Session{RawToken: raw, CSRFToken: data.CSRFToken, Data: data, User: user}, nil
}

// StepUpFresh reports whether the session was verified recently.
func (s *Session) StepUpFresh() bool {
	if s == nil || s.Data.StepUpAt.IsZero() {
		return false
	}
	return time.Since(s.Data.StepUpAt) <= stepUpTTL
}

// Revoke revokes the session.
func (s *Service) Revoke(sess *Session) error {
	return s.store.RevokeSession(sess.Data.IDHash, time.Now().UTC())
}

func (s *Service) loadUser(admin store.Admin) (*User, error) {
	id, err := hex.DecodeString(admin.ID)
	if err != nil {
		return nil, err
	}
	records, err := s.store.CredentialsByUser(admin.ID)
	if err != nil {
		return nil, err
	}
	creds := make([]webauthn.Credential, 0, len(records))
	for _, record := range records {
		creds = append(creds, record.Credential)
	}
	return &User{
		ID:          id,
		Username:    admin.Username,
		DisplayName: admin.DisplayName,
		Credentials: creds,
	}, nil
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return b
}

func randomHex(n int) string { return hex.EncodeToString(randomBytes(n)) }

func boolPtr(v bool) *bool { return &v }
