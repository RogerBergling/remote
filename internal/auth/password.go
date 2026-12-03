package auth

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"

	"github.com/RogerBergling/remote/internal/store"
)

const (
	argonMemory      = 64 * 1024
	argonIterations  = 3
	argonParallelism = 2
	argonSaltLength  = 16
	argonKeyLength   = 32

	passwordMin = 12
	passwordMax = 200

	maxFailures   = 5
	failureWindow = 15 * time.Minute
)

// HashPassword returns an Argon2id PHC string.
func HashPassword(password string) (string, error) {
	salt := randomBytes(argonSaltLength)
	key := argon2.IDKey([]byte(password), salt, argonIterations, argonMemory, argonParallelism, argonKeyLength)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		argonMemory, argonIterations, argonParallelism,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

func verifyPassword(encoded, password string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != "v=19" {
		return false
	}
	var memory, iterations uint32
	var parallelism uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &iterations, &parallelism); err != nil {
		return false
	}
	if memory == 0 || iterations == 0 || parallelism == 0 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) == 0 {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, iterations, memory, parallelism, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

func validatePassword(password string) error {
	if len(password) < passwordMin {
		return fmt.Errorf("%w: use at least %d characters", ErrPasswordPolicy, passwordMin)
	}
	if len(password) > passwordMax {
		return fmt.Errorf("%w: use at most %d characters", ErrPasswordPolicy, passwordMax)
	}
	if strings.TrimSpace(password) == "" {
		return fmt.Errorf("%w: password cannot be blank", ErrPasswordPolicy)
	}
	return nil
}

// BootstrapPassword creates the first admin with a password and no passkey.
func (s *Service) BootstrapPassword(token, username, displayName, password string) (*Session, error) {
	username = strings.TrimSpace(username)
	displayName = strings.TrimSpace(displayName)
	if !usernameRE.MatchString(username) {
		return nil, errors.New("username must be 3-64 characters: letters, numbers, dot, underscore, hyphen")
	}
	if displayName == "" || len(displayName) > 100 {
		return nil, errors.New("display name must be 1-100 characters")
	}
	if err := validatePassword(password); err != nil {
		return nil, err
	}
	hasAdmin, err := s.store.HasAdmin()
	if err != nil {
		return nil, err
	}
	if hasAdmin {
		return nil, ErrBootstrapUnavailable
	}
	if err := s.store.ValidateBootstrapToken(token); err != nil {
		return nil, ErrBootstrapUnavailable
	}

	hash, err := HashPassword(password)
	if err != nil {
		return nil, err
	}
	userID := randomBytes(32)
	adminID := hex.EncodeToString(userID)
	admin := store.Admin{
		ID:           adminID,
		Username:     username,
		DisplayName:  displayName,
		PasswordHash: hash,
		CreatedAt:    time.Now().UTC(),
	}
	if err := s.store.CreateAdminWithPassword(admin); err != nil {
		return nil, err
	}
	if err := s.store.ConsumeBootstrapTokenHash(store.HashToken(token)); err != nil {
		s.logger.Warn("consume bootstrap token", "error", err)
	}
	user := &User{ID: userID, Username: username, DisplayName: displayName}
	session, err := s.newSession(user, "", "")
	if err != nil {
		return nil, err
	}
	_ = s.store.Audit("admin", adminID, "auth.bootstrap_password", "admin", adminID, "",
		map[string]string{"username": username})
	return session, nil
}

// PasswordLogin verifies a username and password and creates a session.
func (s *Service) PasswordLogin(username, password, ipHash, uaHash string) (*Session, error) {
	username = strings.TrimSpace(username)
	key := strings.ToLower(username) + "\x00" + ipHash
	if !s.allowAttempt(key) {
		return nil, ErrRateLimited
	}

	admin, err := s.store.AdminByUsername(username)
	if err != nil {
		_ = verifyPassword(s.dummyHash, password)
		s.recordFailure(key)
		return nil, ErrInvalidLogin
	}
	if admin.PasswordHash == "" {
		_ = verifyPassword(s.dummyHash, password)
		s.recordFailure(key)
		return nil, ErrInvalidLogin
	}
	if !verifyPassword(admin.PasswordHash, password) {
		s.recordFailure(key)
		return nil, ErrInvalidLogin
	}
	s.clearFailures(key)
	user, err := s.loadUser(admin)
	if err != nil {
		return nil, err
	}
	session, err := s.newSession(user, ipHash, uaHash)
	if err != nil {
		return nil, err
	}
	_ = s.store.Audit("admin", admin.ID, "auth.password_login", "admin", admin.ID, ipHash, nil)
	return session, nil
}

// PasswordStepUp verifies the current admin password and marks the session.
func (s *Service) PasswordStepUp(sess *Session, password, ipHash string) error {
	key := "stepup:" + sess.Data.UserID + "\x00" + ipHash
	if !s.allowAttempt(key) {
		return ErrRateLimited
	}
	admin, err := s.store.AdminByID(sess.Data.UserID)
	if err != nil || admin.PasswordHash == "" {
		_ = verifyPassword(s.dummyHash, password)
		s.recordFailure(key)
		return ErrInvalidLogin
	}
	if !verifyPassword(admin.PasswordHash, password) {
		s.recordFailure(key)
		return ErrInvalidLogin
	}
	s.clearFailures(key)
	if err := s.store.SetStepUp(sess.Data.IDHash, time.Now().UTC()); err != nil {
		return err
	}
	_ = s.store.Audit("admin", admin.ID, "auth.stepup_password", "admin", admin.ID, ipHash, nil)
	return nil
}

// ChangePassword verifies the current password and stores a new one.
func (s *Service) ChangePassword(sess *Session, current, next string) error {
	if err := validatePassword(next); err != nil {
		return err
	}
	admin, err := s.store.AdminByID(sess.Data.UserID)
	if err != nil {
		return ErrUnauthorized
	}
	if admin.PasswordHash == "" || !verifyPassword(admin.PasswordHash, current) {
		return ErrInvalidLogin
	}
	hash, err := HashPassword(next)
	if err != nil {
		return err
	}
	if err := s.store.SetPassword(admin.ID, hash); err != nil {
		return err
	}
	_ = s.store.Audit("admin", admin.ID, "auth.password_changed", "admin", admin.ID, "", nil)
	return nil
}

// HasPassword reports whether the admin has a password credential.
func (s *Service) HasPassword(userID string) bool {
	admin, err := s.store.AdminByID(userID)
	return err == nil && admin.PasswordHash != ""
}

// HasPasskeys reports whether the admin has any WebAuthn credentials.
func (s *Service) HasPasskeys(userID string) bool {
	records, err := s.store.CredentialsByUser(userID)
	return err == nil && len(records) > 0
}

func (s *Service) allowAttempt(key string) bool {
	s.failMu.Lock()
	defer s.failMu.Unlock()
	cutoff := time.Now().Add(-failureWindow)
	attempts := s.failures[key][:0]
	for _, at := range s.failures[key] {
		if at.After(cutoff) {
			attempts = append(attempts, at)
		}
	}
	if len(attempts) == 0 {
		delete(s.failures, key)
		return true
	}
	s.failures[key] = attempts
	return len(attempts) < maxFailures
}

func (s *Service) recordFailure(key string) {
	s.failMu.Lock()
	defer s.failMu.Unlock()
	if len(s.failures) > 5000 {
		cutoff := time.Now().Add(-failureWindow)
		for k, attempts := range s.failures {
			if len(attempts) == 0 || attempts[len(attempts)-1].Before(cutoff) {
				delete(s.failures, k)
			}
		}
	}
	s.failures[key] = append(s.failures[key], time.Now())
}

func (s *Service) clearFailures(key string) {
	s.failMu.Lock()
	defer s.failMu.Unlock()
	delete(s.failures, key)
}
