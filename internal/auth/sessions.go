package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"net/netip"
	"sync"
	"time"
)

// NewID returns 32 random bytes, URL-safe base64 encoded.
func NewID() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// ServerSession proves the server password for one browser.
type ServerSession struct {
	ID       string
	CSRF     string
	Lang     string // explicit language choice, "" = Accept-Language
	Actor    string // how the user signed in, for the audit log: "password" or `passkey "<name>"`
	Passkey  string // the ID of the server passkey it was opened with, "" for the password
	Client   string // the address the user signed in from, for the audit log
	created  time.Time
	lastSeen time.Time

	mu sync.Mutex
	// upgradeUntil is until when the browser may add a passkey without
	// typing the server password again: shortly after it signed in with
	// the password. Zero once used.
	upgradeUntil time.Time
}

// OfferUpgrade lets the browser add a passkey without the server password
// for d, once: right after a login with the password.
func (s *ServerSession) OfferUpgrade(d time.Duration) {
	s.mu.Lock()
	s.upgradeUntil = time.Now().Add(d)
	s.mu.Unlock()
}

// UpgradeDue reports whether the offer of OfferUpgrade still stands.
func (s *ServerSession) UpgradeDue() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return time.Now().Before(s.upgradeUntil)
}

// TakeUpgrade uses up the offer of OfferUpgrade: it reports whether it
// still stood, and withdraws it.
func (s *ServerSession) TakeUpgrade() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	ok := time.Now().Before(s.upgradeUntil)
	s.upgradeUntil = time.Time{}
	return ok
}

// CSRFOK compares a submitted token in constant time.
func (s *ServerSession) CSRFOK(token string) bool {
	return token != "" && subtle.ConstantTimeCompare([]byte(token), []byte(s.CSRF)) == 1
}

// Sessions is the in-memory store of server sessions.
type Sessions struct {
	Idle time.Duration // ends a session that was not used for so long
	Max  time.Duration // ends every session after so long, used or not; 0 = never

	mu sync.Mutex
	m  map[string]*ServerSession
	// OnEnd is called (outside the lock) for every ended session, so that
	// database sessions of the same browser end too. reason is one of the
	// End constants, or what EndWhere was given.
	OnEnd func(ss *ServerSession, reason string)
}

// Why a session ended.
const (
	EndLogout = "signed out"
	EndIdle   = "not used"
	EndMax    = "maximum duration"
)

// expired returns why ss is over at now, "" while it is not.
func (s *Sessions) expired(ss *ServerSession, now time.Time) string {
	switch {
	case now.Sub(ss.lastSeen) > s.Idle:
		return EndIdle
	case s.Max > 0 && now.Sub(ss.created) > s.Max:
		return EndMax
	}
	return ""
}

func (s *Sessions) ended(ss *ServerSession, reason string) {
	if s.OnEnd != nil {
		s.OnEnd(ss, reason)
	}
}

// NewSessions creates an empty store.
func NewSessions(idle time.Duration) *Sessions {
	return &Sessions{Idle: idle, m: map[string]*ServerSession{}}
}

// Create starts a new session; actor says how the user signed in, passkey
// is the ID of the server passkey they used ("" for the password) and
// client their address.
func (s *Sessions) Create(actor, passkey, client string) *ServerSession {
	now := time.Now()
	ss := &ServerSession{ID: NewID(), CSRF: NewID(), Actor: actor, Passkey: passkey, Client: client, created: now, lastSeen: now}
	s.mu.Lock()
	s.m[ss.ID] = ss
	s.mu.Unlock()
	return ss
}

// Get returns a live session and refreshes its idle timer.
func (s *Sessions) Get(id string) *ServerSession {
	s.mu.Lock()
	ss, ok := s.m[id]
	reason := ""
	if ok {
		now := time.Now()
		if reason = s.expired(ss, now); reason == "" {
			ss.lastSeen = now
		} else {
			delete(s.m, id)
		}
	}
	s.mu.Unlock()
	if !ok {
		return nil
	}
	if reason != "" {
		s.ended(ss, reason)
		return nil
	}
	return ss
}

// End removes a session because its user signed out.
func (s *Sessions) End(id string) {
	s.mu.Lock()
	ss, ok := s.m[id]
	delete(s.m, id)
	s.mu.Unlock()
	if ok {
		s.ended(ss, EndLogout)
	}
}

// EndWhere ends the sessions f picks, for reason, and returns how many.
func (s *Sessions) EndWhere(reason string, f func(*ServerSession) bool) int {
	return s.endWhere(func(ss *ServerSession) string {
		if f(ss) {
			return reason
		}
		return ""
	})
}

// Sweep ends the sessions that are over; call it periodically.
func (s *Sessions) Sweep() {
	now := time.Now()
	s.endWhere(func(ss *ServerSession) string { return s.expired(ss, now) })
}

// endWhere ends every session why returns a reason for.
func (s *Sessions) endWhere(why func(*ServerSession) string) int {
	ended := map[*ServerSession]string{}
	s.mu.Lock()
	for id, ss := range s.m {
		if reason := why(ss); reason != "" {
			delete(s.m, id)
			ended[ss] = reason
		}
	}
	s.mu.Unlock()
	for ss, reason := range ended {
		s.ended(ss, reason)
	}
	return len(ended)
}

// ClientKey is what a Limiter counts a client's address under. An IPv6
// client has at least a /64 of addresses to itself, so it counts as a whole;
// an IPv4 address counts alone, also when written as an IPv6 one.
func ClientKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap().WithZone("")
	if a.Is4() {
		return a.String()
	}
	p, _ := a.Prefix(64)
	return p.String()
}

// Limiter allows a fixed number of failures per key within a window.
type Limiter struct {
	Max    int
	Window time.Duration

	mu sync.Mutex
	m  map[string][]time.Time
}

// NewLimiter creates a limiter.
func NewLimiter(max int, window time.Duration) *Limiter {
	return &Limiter{Max: max, Window: window, m: map[string][]time.Time{}}
}

func (l *Limiter) prune(key string, now time.Time) []time.Time {
	ts := l.m[key]
	i := 0
	for ; i < len(ts) && now.Sub(ts[i]) > l.Window; i++ {
	}
	ts = ts[i:]
	if len(ts) == 0 {
		delete(l.m, key)
	} else {
		l.m[key] = ts
	}
	return ts
}

// Blocked reports whether key has used up its failures.
func (l *Limiter) Blocked(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.prune(key, time.Now())) >= l.Max
}

// Take counts an attempt before it is checked and reports whether it may
// be made: false when key has used up its failures. Unlike Blocked and then
// Fail, parallel attempts cannot pass it together. After a success call
// Reset; when the attempt turned out to be none, Forgive.
func (l *Limiter) Take(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	ts := l.prune(key, now)
	if len(ts) >= l.Max {
		return false
	}
	l.m[key] = append(ts, now)
	return true
}

// Forgive takes back the last attempt counted for key.
func (l *Limiter) Forgive(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if ts := l.m[key]; len(ts) > 1 {
		l.m[key] = ts[:len(ts)-1]
	} else {
		delete(l.m, key)
	}
}

// Fail records a failed attempt.
func (l *Limiter) Fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.m[key] = append(l.prune(key, now), now)
}

// Reset clears the failures of key after a success.
func (l *Limiter) Reset(key string) {
	l.mu.Lock()
	delete(l.m, key)
	l.mu.Unlock()
}

// Sweep drops keys whose failures are all older than the window, so that
// the map does not grow with every client that ever failed.
func (l *Limiter) Sweep() {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	for k := range l.m {
		l.prune(k, now)
	}
}
