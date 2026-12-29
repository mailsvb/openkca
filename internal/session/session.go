// Package session keeps the database sessions: which browser has which
// database open with which keyring. A keyring (the database's unwrapped
// DEK) lives only in memory and is wiped when its session ends. A session
// whose database is still being converted has a conversion instead and
// no keyring yet.
package session

import (
	"sync"
	"time"

	"github.com/mailsvb/openkca/internal/approval"
	"github.com/mailsvb/openkca/internal/auth"
	"github.com/mailsvb/openkca/internal/store"
	"github.com/mailsvb/openkca/internal/vault"
)

// Session is one open database in one browser.
type Session struct {
	ID       string
	ServerID string // the server session it belongs to
	DBName   string
	Handle   *store.Handle
	// The approvals of single actions: taking out private keys and
	// changing the unlock methods.
	approval.Set

	mu         sync.Mutex
	keyring    *vault.Keyring
	conversion *store.Conversion
	lastSeen   time.Time
	pending    Wipeable
	method     string    // the unlock method the session was opened with
	confirmed  time.Time // until when options may be changed
	recovery   string    // see SetRecovery
	credential string    // the WebAuthn credential ID it was opened with
	actor      string    // who opened it, and from where
	client     string
}

// ConfirmFor is how long a login or a re-confirmation allows changes to
// the options (a variable for tests). What takes out private keys or
// changes the unlock methods needs an approval of its own (Approve).
var ConfirmFor = 2 * time.Minute

// Confirm records that the user just proved an unlock method again (or
// logged in): changes to the options are allowed for ConfirmFor.
func (s *Session) Confirm() {
	s.mu.Lock()
	s.confirmed = time.Now().Add(ConfirmFor)
	s.mu.Unlock()
}

// Confirmed reports whether changes to the options are allowed.
func (s *Session) Confirmed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return time.Now().Before(s.confirmed)
}

// ConfirmedUntil returns the end of the confirmation window.
func (s *Session) ConfirmedUntil() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.confirmed
}

// SetMethod records the unlock method the session was opened with.
func (s *Session) SetMethod(id string) {
	s.mu.Lock()
	s.method = id
	s.mu.Unlock()
}

// Method returns the UUID of the unlock method the session was opened
// with, "" if unknown.
func (s *Session) Method() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.method
}

// SetRecovery marks a session opened with the backup code whose UUID is id:
// its user has no other way to prove who they are, so the session may add
// unlock methods without a confirmation until it has one. "" ends that.
func (s *Session) SetRecovery(id string) {
	s.mu.Lock()
	s.recovery = id
	s.mu.Unlock()
}

// Recovery returns the UUID passed to SetRecovery, "" for none.
func (s *Session) Recovery() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recovery
}

// SetUser records who opened the session and from which address, for the
// audit log.
func (s *Session) SetUser(actor, client string) {
	s.mu.Lock()
	s.actor, s.client = actor, client
	s.mu.Unlock()
}

// User returns what SetUser recorded.
func (s *Session) User() (actor, client string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.actor, s.client
}

// SetCredential records the WebAuthn credential the session was opened
// with.
func (s *Session) SetCredential(id []byte) {
	s.mu.Lock()
	s.credential = string(id)
	s.mu.Unlock()
}

// Credential returns the ID passed to SetCredential, nil for none.
func (s *Session) Credential() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return []byte(s.credential)
}

func (s *Session) idle(max time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return time.Since(s.lastSeen) > max
}

// Wipeable is per-session state that holds secrets (an import in review
// with decrypted keys) and must be cleared when the session ends.
type Wipeable interface{ Wipe() }

// Pending returns the session's pending state, if any.
func (s *Session) Pending() Wipeable {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pending
}

// SetPending replaces the pending state, wiping the previous one.
func (s *Session) SetPending(v Wipeable) {
	s.mu.Lock()
	if s.pending != nil && s.pending != v {
		s.pending.Wipe()
	}
	s.pending = v
	s.mu.Unlock()
}

// Keyring returns the session's keyring, nil while the database is being
// converted.
func (s *Session) Keyring() *vault.Keyring {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.keyring
}

// SetKeyring replaces the keyring (after a password change, or when a
// conversion has finished), wiping the previous one.
func (s *Session) SetKeyring(kr *vault.Keyring) {
	s.mu.Lock()
	if s.keyring != nil && s.keyring != kr {
		s.keyring.Wipe()
	}
	s.keyring = kr
	s.conversion = nil
	s.mu.Unlock()
}

// Conversion returns the conversion the session waits for, if any.
func (s *Session) Conversion() *store.Conversion {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conversion
}

// Ready reports whether the session has its keyring.
func (s *Session) Ready() bool { return s.Keyring() != nil }

func (s *Session) wipe() {
	s.mu.Lock()
	if s.keyring != nil {
		s.keyring.Wipe()
		s.keyring = nil
	}
	s.conversion = nil
	if s.pending != nil {
		s.pending.Wipe()
		s.pending = nil
	}
	s.confirmed, s.recovery = time.Time{}, ""
	s.mu.Unlock()
}

// Manager holds all database sessions.
type Manager struct {
	Idle time.Duration
	// OnEnd is called for every ended session that had its database open,
	// before the database is released; reason says why it ended.
	OnEnd func(s *Session, reason string)

	mu sync.Mutex
	m  map[key]*Session
}

// key names a session: a server session has each database open once.
type key struct{ serverID, dbName string }

// NewManager creates an empty manager.
func NewManager(idle time.Duration) *Manager {
	return &Manager{Idle: idle, m: map[key]*Session{}}
}

// Create starts a session, in place of the one the server session has on
// that database already. It takes ownership of h (released on End) and
// of kr, or, for a database being converted, waits for conv.
func (m *Manager) Create(serverID, dbName string, h *store.Handle, kr *vault.Keyring, conv *store.Conversion) *Session {
	s := &Session{ID: auth.NewID(), ServerID: serverID, DBName: dbName, Handle: h,
		keyring: kr, conversion: conv, lastSeen: time.Now()}
	k := key{serverID, dbName}
	m.mu.Lock()
	old := m.m[k]
	m.m[k] = s
	m.mu.Unlock()
	if old != nil {
		m.close(old, "opened again")
	}
	return s
}

// Get returns the live session of a server session on a database and
// refreshes its idle timer.
func (m *Manager) Get(serverID, dbName string) *Session {
	s := m.Look(serverID, dbName)
	if s != nil {
		s.mu.Lock()
		s.lastSeen = time.Now()
		s.mu.Unlock()
	}
	return s
}

// Look is Get without refreshing the idle timer.
func (m *Manager) Look(serverID, dbName string) *Session {
	k := key{serverID, dbName}
	m.mu.Lock()
	s, ok := m.m[k]
	if !ok {
		m.mu.Unlock()
		return nil
	}
	if s.idle(m.Idle) {
		delete(m.m, k)
		m.mu.Unlock()
		m.close(s, auth.EndIdle)
		return nil
	}
	m.mu.Unlock()
	return s
}

// Left returns how long a session lasts when it is not used any more.
func (m *Manager) Left(s *Session) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return m.Idle - time.Since(s.lastSeen)
}

func (m *Manager) close(s *Session, reason string) {
	open := s.Ready()
	s.wipe()
	if s.Handle != nil {
		if open && m.OnEnd != nil {
			m.OnEnd(s, reason)
		}
		s.Handle.Release()
	}
}

// End closes one session, for reason.
func (m *Manager) End(id, reason string) {
	m.EndWhere(reason, func(s *Session) bool { return s.ID == id })
}

// EndServer closes every database session of one server session.
func (m *Manager) EndServer(serverID, reason string) {
	m.EndWhere(reason, func(s *Session) bool { return s.ServerID == serverID })
}

// EndDatabase closes every session on a database except keep.
func (m *Manager) EndDatabase(dbName, keep, reason string) {
	m.EndWhere(reason, func(s *Session) bool { return s.DBName == dbName && s.ID != keep })
}

// EndMethod closes every session on a database that was opened with the
// unlock method id, except keep.
func (m *Manager) EndMethod(dbName, id, keep, reason string) {
	m.EndWhere(reason, func(s *Session) bool { return s.DBName == dbName && s.ID != keep && s.Method() == id })
}

// Sweep closes idle sessions.
func (m *Manager) Sweep() {
	m.EndWhere(auth.EndIdle, func(s *Session) bool { return s.idle(m.Idle) })
}

// CloseAll ends every session (shutdown).
func (m *Manager) CloseAll() { m.EndWhere("server stopped", func(*Session) bool { return true }) }

// EndWhere closes the sessions f picks, for reason.
func (m *Manager) EndWhere(reason string, f func(*Session) bool) {
	var ended []*Session
	m.mu.Lock()
	for id, s := range m.m {
		if f(s) {
			delete(m.m, id)
			ended = append(ended, s)
		}
	}
	m.mu.Unlock()
	for _, s := range ended {
		m.close(s, reason)
	}
}

// OpenDatabases lists the database names this server session has open.
func (m *Manager) OpenDatabases(serverID string) map[string]bool {
	out := map[string]bool{}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.m {
		if s.ServerID == serverID {
			out[s.DBName] = true
		}
	}
	return out
}
