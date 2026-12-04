// Package store is the SQLite persistence layer.
package store

import (
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	_ "modernc.org/sqlite"
)

// ErrNotFound is returned when a row does not exist.
var ErrNotFound = errors.New("not found")

// Admin is the single administrator account.
type Admin struct {
	ID           string
	Username     string
	DisplayName  string
	PasswordHash string
	CreatedAt    time.Time
	DisabledAt   *time.Time
}

// CredentialRecord is a stored WebAuthn credential.
type CredentialRecord struct {
	ID         string
	UserID     string
	Label      string
	Credential webauthn.Credential
	CreatedAt  time.Time
	LastUsedAt time.Time
}

// Session is an authenticated admin session. Only the hash of the token is stored.
type Session struct {
	IDHash     string
	UserID     string
	CSRFToken  string
	IPHash     string
	UAHash     string
	CreatedAt  time.Time
	LastSeenAt time.Time
	ExpiresAt  time.Time
	StepUpAt   time.Time
	RevokedAt  *time.Time
}

// Challenge is a pending WebAuthn ceremony.
type Challenge struct {
	ID          string
	Kind        string
	UserID      string
	Username    string
	DisplayName string
	TokenHash   string
	SessionHash string
	SessionData webauthn.SessionData
	CreatedAt   time.Time
	ExpiresAt   time.Time
}

// Ticket is a public support request.
type Ticket struct {
	ID              string
	PublicRef       string
	DisplayName     string
	Issue           string
	Status          string
	CreatedAt       time.Time
	ExpiresAt       time.Time
	ClaimedAt       *time.Time
	ClaimedBy       string
	ClosedAt        *time.Time
	IPHash          string
	ClientIP        string
	ClientUserAgent string
	ClientInfo      string
}

// ViewSession is one admin-to-user screen-view session.
type ViewSession struct {
	ID        string
	TicketID  string
	AdminID   string
	Status    string // pending, active, ended
	Mode      string // webrtc or relay
	CreatedAt time.Time
	StartedAt *time.Time
	EndedAt   *time.Time
	ConsentAt *time.Time
	EndedBy   string
}

// TicketMessage is a chat message attached to a ticket.
type TicketMessage struct {
	ID        string
	TicketID  string
	Sender    string // user, admin, system
	Body      string
	CreatedAt time.Time
}

// Store wraps the SQLite database.
type Store struct {
	db *sql.DB
}

const schema = `
CREATE TABLE IF NOT EXISTS admin_user (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    display_name TEXT NOT NULL,
    password_hash TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    disabled_at INTEGER
);

CREATE TABLE IF NOT EXISTS webauthn_credential (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES admin_user(id) ON DELETE CASCADE,
    label TEXT NOT NULL DEFAULT '',
    credential_json BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    last_used_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_credential_user ON webauthn_credential(user_id);

CREATE TABLE IF NOT EXISTS admin_session (
    id_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES admin_user(id) ON DELETE CASCADE,
    csrf_token TEXT NOT NULL,
    ip_hash TEXT NOT NULL DEFAULT '',
    ua_hash TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    step_up_at INTEGER NOT NULL DEFAULT 0,
    revoked_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_session_user ON admin_session(user_id);

CREATE TABLE IF NOT EXISTS webauthn_challenge (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    user_id TEXT NOT NULL DEFAULT '',
    username TEXT NOT NULL DEFAULT '',
    display_name TEXT NOT NULL DEFAULT '',
    token_hash TEXT NOT NULL DEFAULT '',
    session_hash TEXT NOT NULL DEFAULT '',
    session_json BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS bootstrap (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    token_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at INTEGER
);

CREATE TABLE IF NOT EXISTS ticket (
    id TEXT PRIMARY KEY,
    public_ref TEXT NOT NULL UNIQUE,
    secret_hash TEXT NOT NULL,
    display_name TEXT NOT NULL,
    issue TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    claimed_at INTEGER,
    claimed_by TEXT,
    closed_at INTEGER,
    ip_hash TEXT NOT NULL DEFAULT '',
    client_ip TEXT NOT NULL DEFAULT '',
    client_user_agent TEXT NOT NULL DEFAULT '',
    client_info TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_ticket_status ON ticket(status, expires_at);
CREATE INDEX IF NOT EXISTS idx_ticket_secret ON ticket(secret_hash);

CREATE TABLE IF NOT EXISTS ticket_event (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_id TEXT NOT NULL REFERENCES ticket(id) ON DELETE CASCADE,
    ts INTEGER NOT NULL,
    type TEXT NOT NULL,
    actor_type TEXT NOT NULL,
    actor_id TEXT NOT NULL DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS view_session (
    id TEXT PRIMARY KEY,
    ticket_id TEXT NOT NULL REFERENCES ticket(id) ON DELETE CASCADE,
    admin_id TEXT NOT NULL,
    status TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'webrtc',
    created_at INTEGER NOT NULL,
    started_at INTEGER,
    ended_at INTEGER,
    consent_at INTEGER,
    ended_by TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_view_active_ticket
    ON view_session(ticket_id) WHERE status IN ('pending','active');
CREATE INDEX IF NOT EXISTS idx_view_ticket ON view_session(ticket_id, created_at);

CREATE TABLE IF NOT EXISTS ticket_message (
    id TEXT PRIMARY KEY,
    ticket_id TEXT NOT NULL REFERENCES ticket(id) ON DELETE CASCADE,
    sender TEXT NOT NULL,
    body TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ticket_message
    ON ticket_message(ticket_id, created_at);

CREATE TABLE IF NOT EXISTS audit_event (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    actor_type TEXT NOT NULL,
    actor_id TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    target_type TEXT NOT NULL DEFAULT '',
    target_id TEXT NOT NULL DEFAULT '',
    ip_hash TEXT NOT NULL DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_event(ts);
`

// Open opens the database, applies the schema, and enables WAL.
func Open(path string) (*Store, error) {
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create database directory: %w", err)
		}
	}

	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)

	for _, pragma := range []string{
		"PRAGMA journal_mode=WAL",
		"PRAGMA foreign_keys=ON",
		"PRAGMA busy_timeout=5000",
	} {
		if _, err := db.Exec(pragma); err != nil {
			db.Close()
			return nil, fmt.Errorf("%s: %w", pragma, err)
		}
	}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("apply schema: %w", err)
	}
	if err := ensureColumn(db, "admin_user", "password_hash", "TEXT NOT NULL DEFAULT ''"); err != nil {
		db.Close()
		return nil, err
	}
	if err := ensureColumn(db, "view_session", "mode", "TEXT NOT NULL DEFAULT 'webrtc'"); err != nil {
		db.Close()
		return nil, err
	}
	if err := ensureColumn(db, "ticket", "client_ip", "TEXT NOT NULL DEFAULT ''"); err != nil {
		db.Close()
		return nil, err
	}
	if err := ensureColumn(db, "ticket", "client_user_agent", "TEXT NOT NULL DEFAULT ''"); err != nil {
		db.Close()
		return nil, err
	}
	if err := ensureColumn(db, "ticket", "client_info", "TEXT NOT NULL DEFAULT '{}'"); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

// ensureColumn adds a column to an existing SQLite table. It keeps older
// databases from the pre-password build working without a manual migration.
func ensureColumn(db *sql.DB, table, column, definition string) error {
	rows, err := db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return err
	}
	defer rows.Close()

	found := false
	for rows.Next() {
		var cid int
		var name, typ string
		var notNull, pk int
		var defaultValue any
		if err := rows.Scan(&cid, &name, &typ, &notNull, &defaultValue, &pk); err != nil {
			return err
		}
		if name == column {
			found = true
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if found {
		return nil
	}
	_, err = db.Exec("ALTER TABLE " + table + " ADD COLUMN " + column + " " + definition)
	return err
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// DB exposes the handle for tests and rare maintenance tasks.
func (s *Store) DB() *sql.DB { return s.db }

// HashToken returns a hex SHA-256 hash used for opaque tokens.
func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// HasAdmin reports whether the administrator account exists.
func (s *Store) HasAdmin() (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM admin_user`).Scan(&n)
	return n > 0, err
}

// CreateAdminWithCredential creates the admin and the first credential atomically.
func (s *Store) CreateAdminWithCredential(admin Admin, cred CredentialRecord) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(
		`INSERT INTO admin_user(id, username, display_name, created_at) VALUES(?,?,?,?)`,
		admin.ID, admin.Username, admin.DisplayName, admin.CreatedAt.Unix(),
	); err != nil {
		return err
	}

	blob, err := json.Marshal(cred.Credential)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(
		`INSERT INTO webauthn_credential(id, user_id, label, credential_json, created_at, last_used_at)
		 VALUES(?,?,?,?,?,?)`,
		cred.ID, cred.UserID, cred.Label, blob, cred.CreatedAt.Unix(), cred.LastUsedAt.Unix(),
	); err != nil {
		return err
	}
	return tx.Commit()
}

// CreateAdminWithPassword creates an admin with a password and no passkey.
func (s *Store) CreateAdminWithPassword(admin Admin) error {
	_, err := s.db.Exec(
		`INSERT INTO admin_user(id, username, display_name, password_hash, created_at)
		 VALUES(?,?,?,?,?)`,
		admin.ID, admin.Username, admin.DisplayName, admin.PasswordHash, admin.CreatedAt.Unix(),
	)
	return err
}

// SetPassword replaces the password hash.
func (s *Store) SetPassword(userID, hash string) error {
	res, err := s.db.Exec(`UPDATE admin_user SET password_hash = ? WHERE id = ?`, hash, userID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// AdminByUsername loads an admin by username.
func (s *Store) AdminByUsername(username string) (Admin, error) {
	return scanAdmin(s.db.QueryRow(
		`SELECT id, username, display_name, password_hash, created_at, disabled_at
		 FROM admin_user WHERE username = ? COLLATE NOCASE`, username))
}

// AdminByID loads an admin by ID.
func (s *Store) AdminByID(id string) (Admin, error) {
	return scanAdmin(s.db.QueryRow(
		`SELECT id, username, display_name, password_hash, created_at, disabled_at
		 FROM admin_user WHERE id = ?`, id))
}

func scanAdmin(row *sql.Row) (Admin, error) {
	var a Admin
	var created int64
	var disabled sql.NullInt64
	if err := row.Scan(&a.ID, &a.Username, &a.DisplayName, &a.PasswordHash, &created, &disabled); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return a, ErrNotFound
		}
		return a, err
	}
	a.CreatedAt = time.Unix(created, 0).UTC()
	if disabled.Valid {
		t := time.Unix(disabled.Int64, 0).UTC()
		a.DisabledAt = &t
	}
	return a, nil
}

// CredentialsByUser returns all credentials for a user.
func (s *Store) CredentialsByUser(userID string) ([]CredentialRecord, error) {
	rows, err := s.db.Query(
		`SELECT id, user_id, label, credential_json, created_at, last_used_at
		 FROM webauthn_credential WHERE user_id = ? ORDER BY created_at`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []CredentialRecord
	for rows.Next() {
		var c CredentialRecord
		var blob []byte
		var created, lastUsed int64
		if err := rows.Scan(&c.ID, &c.UserID, &c.Label, &blob, &created, &lastUsed); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(blob, &c.Credential); err != nil {
			return nil, err
		}
		c.CreatedAt = time.Unix(created, 0).UTC()
		c.LastUsedAt = time.Unix(lastUsed, 0).UTC()
		out = append(out, c)
	}
	return out, rows.Err()
}

// AddCredential stores a new credential.
func (s *Store) AddCredential(cred CredentialRecord) error {
	blob, err := json.Marshal(cred.Credential)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT INTO webauthn_credential(id, user_id, label, credential_json, created_at, last_used_at)
		 VALUES(?,?,?,?,?,?)`,
		cred.ID, cred.UserID, cred.Label, blob, cred.CreatedAt.Unix(), cred.LastUsedAt.Unix(),
	)
	return err
}

// UpdateCredential persists the updated signature counter and flags.
func (s *Store) UpdateCredential(userID string, cred webauthn.Credential, usedAt time.Time) error {
	blob, err := json.Marshal(cred)
	if err != nil {
		return err
	}
	res, err := s.db.Exec(
		`UPDATE webauthn_credential SET credential_json = ?, last_used_at = ?
		 WHERE user_id = ? AND id = ?`,
		blob, usedAt.Unix(), userID, credentialID(cred.ID),
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func credentialID(id []byte) string { return base64.RawURLEncoding.EncodeToString(id) }

// CreateSession stores a session and returns nothing; the caller keeps the raw token.
func (s *Store) CreateSession(sess Session) error {
	_, err := s.db.Exec(
		`INSERT INTO admin_session(id_hash, user_id, csrf_token, ip_hash, ua_hash,
		 created_at, last_seen_at, expires_at, step_up_at)
		 VALUES(?,?,?,?,?,?,?,?,?)`,
		sess.IDHash, sess.UserID, sess.CSRFToken, sess.IPHash, sess.UAHash,
		sess.CreatedAt.Unix(), sess.LastSeenAt.Unix(), sess.ExpiresAt.Unix(), sess.StepUpAt.Unix(),
	)
	return err
}

// SessionByHash loads a session by token hash.
func (s *Store) SessionByHash(idHash string) (Session, error) {
	var sess Session
	var created, lastSeen, expires, stepUp int64
	var revoked sql.NullInt64
	err := s.db.QueryRow(
		`SELECT id_hash, user_id, csrf_token, ip_hash, ua_hash,
		 created_at, last_seen_at, expires_at, step_up_at, revoked_at
		 FROM admin_session WHERE id_hash = ?`, idHash,
	).Scan(&sess.IDHash, &sess.UserID, &sess.CSRFToken, &sess.IPHash, &sess.UAHash,
		&created, &lastSeen, &expires, &stepUp, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return sess, ErrNotFound
	}
	if err != nil {
		return sess, err
	}
	sess.CreatedAt = time.Unix(created, 0).UTC()
	sess.LastSeenAt = time.Unix(lastSeen, 0).UTC()
	sess.ExpiresAt = time.Unix(expires, 0).UTC()
	sess.StepUpAt = time.Unix(stepUp, 0).UTC()
	if revoked.Valid {
		t := time.Unix(revoked.Int64, 0).UTC()
		sess.RevokedAt = &t
	}
	return sess, nil
}

// TouchSession updates last seen time.
func (s *Store) TouchSession(idHash string, at time.Time) error {
	_, err := s.db.Exec(`UPDATE admin_session SET last_seen_at = ? WHERE id_hash = ?`, at.Unix(), idHash)
	return err
}

// SetStepUp marks the session as freshly verified.
func (s *Store) SetStepUp(idHash string, at time.Time) error {
	_, err := s.db.Exec(`UPDATE admin_session SET step_up_at = ? WHERE id_hash = ?`, at.Unix(), idHash)
	return err
}

// RevokeSession revokes one session.
func (s *Store) RevokeSession(idHash string, at time.Time) error {
	_, err := s.db.Exec(`UPDATE admin_session SET revoked_at = ? WHERE id_hash = ?`, at.Unix(), idHash)
	return err
}

// RevokeAllSessions revokes every session for a user.
func (s *Store) RevokeAllSessions(userID string, at time.Time) error {
	_, err := s.db.Exec(`UPDATE admin_session SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL`, at.Unix(), userID)
	return err
}

// CreateChallenge stores a pending ceremony.
func (s *Store) CreateChallenge(c Challenge) error {
	blob, err := json.Marshal(c.SessionData)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT INTO webauthn_challenge(id, kind, user_id, username, display_name,
		 token_hash, session_hash, session_json, created_at, expires_at)
		 VALUES(?,?,?,?,?,?,?,?,?,?)`,
		c.ID, c.Kind, c.UserID, c.Username, c.DisplayName, c.TokenHash, c.SessionHash,
		blob, c.CreatedAt.Unix(), c.ExpiresAt.Unix(),
	)
	return err
}

// TakeChallenge atomically loads and deletes a challenge.
func (s *Store) TakeChallenge(id string) (Challenge, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return Challenge{}, err
	}
	defer tx.Rollback()

	var c Challenge
	var blob []byte
	var created, expires int64
	err = tx.QueryRow(
		`SELECT id, kind, user_id, username, display_name, token_hash, session_hash,
		 session_json, created_at, expires_at
		 FROM webauthn_challenge WHERE id = ?`, id,
	).Scan(&c.ID, &c.Kind, &c.UserID, &c.Username, &c.DisplayName, &c.TokenHash, &c.SessionHash,
		&blob, &created, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	}
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(blob, &c.SessionData); err != nil {
		return c, err
	}
	c.CreatedAt = time.Unix(created, 0).UTC()
	c.ExpiresAt = time.Unix(expires, 0).UTC()

	if _, err := tx.Exec(`DELETE FROM webauthn_challenge WHERE id = ?`, id); err != nil {
		return c, err
	}
	return c, tx.Commit()
}

// EnsureBootstrapToken creates a fresh one-time token when no admin exists.
// It returns the raw token; only its hash is stored.
func (s *Store) EnsureBootstrapToken(raw string, expires time.Time) error {
	hasAdmin, err := s.HasAdmin()
	if err != nil {
		return err
	}
	if hasAdmin {
		_, err := s.db.Exec(`DELETE FROM bootstrap`)
		return err
	}
	_, err = s.db.Exec(
		`INSERT INTO bootstrap(id, token_hash, created_at, expires_at, used_at)
		 VALUES(1,?,?,?,NULL)
		 ON CONFLICT(id) DO UPDATE SET
		   token_hash = excluded.token_hash,
		   created_at = excluded.created_at,
		   expires_at = excluded.expires_at,
		   used_at = NULL`,
		HashToken(raw), time.Now().UTC().Unix(), expires.UTC().Unix(),
	)
	return err
}

// ValidateBootstrapToken checks a raw token against the stored hash.
func (s *Store) ValidateBootstrapToken(raw string) error {
	var hash string
	var expires, used sql.NullInt64
	err := s.db.QueryRow(`SELECT token_hash, expires_at, used_at FROM bootstrap WHERE id = 1`).
		Scan(&hash, &expires, &used)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if used.Valid {
		return errors.New("bootstrap token already used")
	}
	if !expires.Valid || time.Now().UTC().Unix() > expires.Int64 {
		return errors.New("bootstrap token expired")
	}
	if subtle.ConstantTimeCompare([]byte(hash), []byte(HashToken(raw))) != 1 {
		return errors.New("invalid bootstrap token")
	}
	return nil
}

// ConsumeBootstrapTokenHash marks a token hash as used after a successful finish.
func (s *Store) ConsumeBootstrapTokenHash(hash string) error {
	res, err := s.db.Exec(
		`UPDATE bootstrap SET used_at = ? WHERE id = 1 AND used_at IS NULL AND token_hash = ?`,
		time.Now().UTC().Unix(), hash,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return errors.New("bootstrap token not consumable")
	}
	return nil
}

const ticketColumns = `id, public_ref, display_name, issue, status, created_at, expires_at,
	claimed_at, COALESCE(claimed_by,''), closed_at, ip_hash,
	client_ip, client_user_agent, client_info`

// CreateTicketWithSecret inserts a ticket with the supplied secret hash.
func (s *Store) CreateTicketWithSecret(t Ticket, secretHash string) error {
	clientInfo := t.ClientInfo
	if clientInfo == "" {
		clientInfo = "{}"
	}
	_, err := s.db.Exec(
		`INSERT INTO ticket(id, public_ref, secret_hash, display_name, issue, status,
		 created_at, expires_at, ip_hash, client_ip, client_user_agent, client_info)
		 VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
		t.ID, t.PublicRef, secretHash, t.DisplayName, t.Issue, t.Status,
		t.CreatedAt.Unix(), t.ExpiresAt.Unix(), t.IPHash,
		t.ClientIP, t.ClientUserAgent, clientInfo,
	)
	return err
}

// TicketBySecretHash returns a ticket matching a precomputed secret hash.
// Soft-deleted tickets are hidden from the public ticket holder.
func (s *Store) TicketBySecretHash(secretHash string) (Ticket, error) {
	return s.scanTicket(s.db.QueryRow(
		`SELECT `+ticketColumns+` FROM ticket
		 WHERE secret_hash = ? AND status <> 'deleted'`, secretHash))
}

// TicketBySecret returns a ticket matching a raw secret hashed with SHA-256.
// Prefer TicketBySecretHash when the caller uses a keyed hash.
func (s *Store) TicketBySecret(raw string) (Ticket, error) {
	return s.TicketBySecretHash(HashToken(raw))
}

// TicketByID returns a ticket by internal ID.
func (s *Store) TicketByID(id string) (Ticket, error) {
	return s.scanTicket(s.db.QueryRow(
		`SELECT `+ticketColumns+` FROM ticket WHERE id = ?`, id))
}

// TicketsByStatus returns tickets in the given statuses, oldest first.
func (s *Store) TicketsByStatus(statuses ...string) ([]Ticket, error) {
	return s.ticketsByStatus(statuses, false, 0)
}

// RecentTicketsByStatus returns the newest tickets in the given statuses.
func (s *Store) RecentTicketsByStatus(statuses []string, limit int) ([]Ticket, error) {
	return s.ticketsByStatus(statuses, true, limit)
}

func (s *Store) ticketsByStatus(statuses []string, newestFirst bool, limit int) ([]Ticket, error) {
	if len(statuses) == 0 {
		return nil, nil
	}
	query := `SELECT ` + ticketColumns + ` FROM ticket WHERE status IN (`
	args := make([]any, 0, len(statuses)+1)
	for i, status := range statuses {
		if i > 0 {
			query += ","
		}
		query += "?"
		args = append(args, status)
	}
	query += `) ORDER BY created_at `
	if newestFirst {
		query += `DESC`
	} else {
		query += `ASC`
	}
	if limit > 0 {
		query += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Ticket
	for rows.Next() {
		t, err := scanTicketRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) scanTicket(row *sql.Row) (Ticket, error) {
	return scanTicketRow(row)
}

func scanTicketRow(row interface{ Scan(dest ...any) error }) (Ticket, error) {
	var t Ticket
	var created, expires int64
	var claimed, closed sql.NullInt64
	err := row.Scan(&t.ID, &t.PublicRef, &t.DisplayName, &t.Issue, &t.Status,
		&created, &expires, &claimed, &t.ClaimedBy, &closed, &t.IPHash,
		&t.ClientIP, &t.ClientUserAgent, &t.ClientInfo)
	if errors.Is(err, sql.ErrNoRows) {
		return t, ErrNotFound
	}
	if err != nil {
		return t, err
	}
	if t.ClientInfo == "" {
		t.ClientInfo = "{}"
	}
	t.CreatedAt = time.Unix(created, 0).UTC()
	t.ExpiresAt = time.Unix(expires, 0).UTC()
	if claimed.Valid {
		v := time.Unix(claimed.Int64, 0).UTC()
		t.ClaimedAt = &v
	}
	if closed.Valid {
		v := time.Unix(closed.Int64, 0).UTC()
		t.ClosedAt = &v
	}
	return t, nil
}

// ClaimTicket atomically moves a waiting ticket to claimed.
func (s *Store) ClaimTicket(id, adminID string, at, expires time.Time) (bool, error) {
	res, err := s.db.Exec(
		`UPDATE ticket SET status = 'claimed', claimed_at = ?, claimed_by = ?, expires_at = ?
		 WHERE id = ? AND status = 'waiting' AND expires_at > ?`,
		at.Unix(), adminID, expires.Unix(), id, at.Unix(),
	)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// CloseTicket marks a ticket closed.
func (s *Store) CloseTicket(id string, at time.Time) (bool, error) {
	res, err := s.db.Exec(
		`UPDATE ticket SET status = 'closed', closed_at = ?
		 WHERE id = ? AND status IN ('waiting','claimed')`, at.Unix(), id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// MarkTicketSpam removes a ticket from the queue without deleting its history.
func (s *Store) MarkTicketSpam(id string, at time.Time) (bool, error) {
	res, err := s.db.Exec(
		`UPDATE ticket SET status = 'spam', closed_at = ?
		 WHERE id = ? AND status IN ('waiting','claimed')`, at.Unix(), id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// MarkTicketDeleted hides a ticket from public access while retaining it and
// its messages for the admin history.
func (s *Store) MarkTicketDeleted(id string, at time.Time) (bool, error) {
	res, err := s.db.Exec(
		`UPDATE ticket SET status = 'deleted', closed_at = COALESCE(closed_at, ?)
		 WHERE id = ? AND status <> 'deleted'`, at.Unix(), id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// DeleteTicket permanently deletes a ticket and its messages/sessions via the
// foreign-key cascade. This is retained for maintenance, not the admin Delete
// action, which uses MarkTicketDeleted so history remains available.
func (s *Store) DeleteTicket(id string) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM ticket WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// CreateViewSession inserts a pending view session. The partial unique index
// prevents two live sessions for one ticket.
func (s *Store) CreateViewSession(v ViewSession) error {
	mode := v.Mode
	if mode == "" {
		mode = "webrtc"
	}
	_, err := s.db.Exec(
		`INSERT INTO view_session(id, ticket_id, admin_id, status, mode, created_at)
		 VALUES(?,?,?,?,?,?)`,
		v.ID, v.TicketID, v.AdminID, v.Status, mode, v.CreatedAt.Unix(),
	)
	return err
}

// ViewSessionByID loads a view session.
func (s *Store) ViewSessionByID(id string) (ViewSession, error) {
	return scanViewSession(s.db.QueryRow(
		`SELECT id, ticket_id, admin_id, status, mode, created_at, started_at,
		 ended_at, consent_at, COALESCE(ended_by,'')
		 FROM view_session WHERE id = ?`, id))
}

// ActiveViewSessionByTicket returns the pending or active session for a ticket.
func (s *Store) ActiveViewSessionByTicket(ticketID string) (ViewSession, error) {
	return scanViewSession(s.db.QueryRow(
		`SELECT id, ticket_id, admin_id, status, mode, created_at, started_at,
		 ended_at, consent_at, COALESCE(ended_by,'')
		 FROM view_session
		 WHERE ticket_id = ? AND status IN ('pending','active')
		 ORDER BY created_at DESC LIMIT 1`, ticketID))
}

func scanViewSession(row interface{ Scan(dest ...any) error }) (ViewSession, error) {
	var v ViewSession
	var created int64
	var started, ended, consent sql.NullInt64
	err := row.Scan(&v.ID, &v.TicketID, &v.AdminID, &v.Status, &v.Mode, &created,
		&started, &ended, &consent, &v.EndedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return v, ErrNotFound
	}
	if err != nil {
		return v, err
	}
	if v.Mode == "" {
		v.Mode = "webrtc"
	}
	v.CreatedAt = time.Unix(created, 0).UTC()
	if started.Valid {
		t := time.Unix(started.Int64, 0).UTC()
		v.StartedAt = &t
	}
	if ended.Valid {
		t := time.Unix(ended.Int64, 0).UTC()
		v.EndedAt = &t
	}
	if consent.Valid {
		t := time.Unix(consent.Int64, 0).UTC()
		v.ConsentAt = &t
	}
	return v, nil
}

// StartViewSession marks a pending session active. It returns true only on the
// first transition.
func (s *Store) StartViewSession(id string, at time.Time) (bool, error) {
	res, err := s.db.Exec(
		`UPDATE view_session SET status = 'active',
		 started_at = COALESCE(started_at, ?),
		 consent_at = COALESCE(consent_at, ?)
		 WHERE id = ? AND status = 'pending'`,
		at.Unix(), at.Unix(), id,
	)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// EndViewSession ends a live session.
func (s *Store) EndViewSession(id, by string, at time.Time) (bool, error) {
	res, err := s.db.Exec(
		`UPDATE view_session SET status = 'ended', ended_at = ?, ended_by = ?
		 WHERE id = ? AND status IN ('pending','active')`,
		at.Unix(), by, id,
	)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// EndViewSessionsForTicket ends every live session for a ticket.
func (s *Store) EndViewSessionsForTicket(ticketID, by string, at time.Time) (int, error) {
	res, err := s.db.Exec(
		`UPDATE view_session SET status = 'ended', ended_at = ?, ended_by = ?
		 WHERE ticket_id = ? AND status IN ('pending','active')`,
		at.Unix(), by, ticketID,
	)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// AddTicketMessage stores a chat message.
func (s *Store) AddTicketMessage(m TicketMessage) error {
	_, err := s.db.Exec(
		`INSERT INTO ticket_message(id, ticket_id, sender, body, created_at)
		 VALUES(?,?,?,?,?)`,
		m.ID, m.TicketID, m.Sender, m.Body, m.CreatedAt.Unix(),
	)
	return err
}

// TicketMessages returns messages after the supplied time, oldest first.
func (s *Store) TicketMessages(ticketID string, after time.Time) ([]TicketMessage, error) {
	since := int64(0)
	if !after.IsZero() {
		since = after.Unix()
	}
	rows, err := s.db.Query(
		`SELECT id, ticket_id, sender, body, created_at
		 FROM ticket_message
		 WHERE ticket_id = ? AND created_at >= ?
		 ORDER BY created_at ASC LIMIT 500`,
		ticketID, since,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []TicketMessage
	for rows.Next() {
		var m TicketMessage
		var created int64
		if err := rows.Scan(&m.ID, &m.TicketID, &m.Sender, &m.Body, &created); err != nil {
			return nil, err
		}
		m.CreatedAt = time.Unix(created, 0).UTC()
		out = append(out, m)
	}
	return out, rows.Err()
}

// ExpireTickets expires old waiting/claimed tickets.
func (s *Store) ExpireTickets(at time.Time) error {
	_, err := s.db.Exec(
		`UPDATE ticket SET status = 'expired'
		 WHERE status IN ('waiting','claimed') AND expires_at <= ?`, at.Unix())
	return err
}

// CountOpenTicketsByIP counts waiting/claimed tickets for an IP hash.
func (s *Store) CountOpenTicketsByIP(ipHash string) (int, error) {
	var n int
	err := s.db.QueryRow(
		`SELECT COUNT(*) FROM ticket WHERE ip_hash = ? AND status IN ('waiting','claimed')`, ipHash).Scan(&n)
	return n, err
}

// CountOpenTickets counts all waiting/claimed tickets.
func (s *Store) CountOpenTickets() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM ticket WHERE status IN ('waiting','claimed')`).Scan(&n)
	return n, err
}

// TicketEvent records a state change.
func (s *Store) TicketEvent(ticketID, typ, actorType, actorID string, at time.Time, metadata any) error {
	blob := []byte("{}")
	if metadata != nil {
		var err error
		blob, err = json.Marshal(metadata)
		if err != nil {
			return err
		}
	}
	_, err := s.db.Exec(
		`INSERT INTO ticket_event(ticket_id, ts, type, actor_type, actor_id, metadata_json)
		 VALUES(?,?,?,?,?,?)`,
		ticketID, at.Unix(), typ, actorType, actorID, string(blob),
	)
	return err
}

// Audit records an audit event.
func (s *Store) Audit(actorType, actorID, action, targetType, targetID, ipHash string, metadata any) error {
	blob := []byte("{}")
	if metadata != nil {
		var err error
		blob, err = json.Marshal(metadata)
		if err != nil {
			return err
		}
	}
	_, err := s.db.Exec(
		`INSERT INTO audit_event(ts, actor_type, actor_id, action, target_type, target_id, ip_hash, metadata_json)
		 VALUES(?,?,?,?,?,?,?,?)`,
		time.Now().UTC().Unix(), actorType, actorID, action, targetType, targetID, ipHash, string(blob),
	)
	return err
}
