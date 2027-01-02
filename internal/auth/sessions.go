package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"math"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/mailsvb/openkca/internal/approval"
	"github.com/mailsvb/openkca/internal/dbsc"
)

// NewID returns 32 random bytes, URL-safe base64 encoded.
func NewID() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// tokenID returns the ID of the session a token belongs to. Only the
// browser has the token: the server keeps its hash, so that neither its
// memory nor a list of sessions gives one away. The token is random, so a
// plain hash is enough.
func tokenID(token string) string {
	h := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// Login says how and from where a user signed in.
type Login struct {
	User    string // the user's ID
	Name    string // their username then, for the logs should they be removed
	Method  string // "password", `passkey "<name>"` or `security key "<name>"`
	Passkey string // the ID of the passkey or security key they used, "" for none
	Client  string // their address
	Agent   string // their browser's User-Agent
	// Recovery is the ID of the backup code they signed in with, Invite the
	// InviteHash of their one-time link; "" for every other login. Either
	// lets them do nothing but set up how they sign in from now on, after
	// which a new session begins.
	Recovery, Invite string
}

// Restoring reports whether the login is only good for setting up a new way
// to sign in.
func (l Login) Restoring() bool { return l.Recovery != "" || l.Invite != "" }

// ServerSession proves for one browser that a user signed in.
type ServerSession struct {
	ID   string // names the session; the browser's token is not stored
	CSRF string
	Lang string // explicit language choice, "" = Accept-Language
	Login
	// The approvals of single changes to the account (Approve).
	approval.Set
	// Device is the device the session is bound to, if the browser can.
	Device   dbsc.Binding
	created  time.Time
	lastSeen time.Time

	mu sync.Mutex
	// upgradeUntil is until when the browser may add a passkey without
	// typing the password again: shortly after it signed in with
	// the password. Zero once used.
	upgradeUntil time.Time
	once         any // see SetOnce
}

// SetOnce keeps what the session's next page shows just once, such as a new
// backup code.
func (s *ServerSession) SetOnce(v any) {
	s.mu.Lock()
	s.once = v
	s.mu.Unlock()
}

// TakeOnce returns what SetOnce kept and forgets it, nil for nothing.
func (s *ServerSession) TakeOnce() any {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.once
	s.once = nil
	return v
}

// OfferUpgrade lets the browser add a passkey without the password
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
	Idle time.Duration // ends a session that was not used for so long; 0 = never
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

// Forever is how long a session lasts that nothing ends.
const Forever = time.Duration(math.MaxInt64)

// expired returns why ss is over at now, "" while it is not.
func (s *Sessions) expired(ss *ServerSession, now time.Time) string {
	switch {
	case s.Idle > 0 && now.Sub(ss.lastSeen) > s.Idle:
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

// Create starts a new session and returns it with the token for the
// browser.
func (s *Sessions) Create(l Login) (ss *ServerSession, token string) {
	now := time.Now()
	token = NewID()
	ss = &ServerSession{ID: tokenID(token), CSRF: NewID(), Login: l, created: now, lastSeen: now}
	s.mu.Lock()
	s.m[ss.ID] = ss
	s.mu.Unlock()
	return ss, token
}

// Get returns the live session of a token and refreshes its idle timer.
func (s *Sessions) Get(token string) *ServerSession { return s.get(token, true) }

// Look is Get without refreshing the idle timer: asking how long a session
// lasts must not make it last longer.
func (s *Sessions) Look(token string) *ServerSession { return s.get(token, false) }

func (s *Sessions) get(token string, use bool) *ServerSession {
	id := tokenID(token)
	s.mu.Lock()
	ss, ok := s.m[id]
	reason := ""
	if ok {
		now := time.Now()
		if reason = s.expired(ss, now); reason != "" {
			delete(s.m, id)
		} else if use {
			ss.lastSeen = now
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

// ByDevice returns the live session whose device binding is called id, nil
// for none. It does not refresh the idle timer.
func (s *Sessions) ByDevice(id string) *ServerSession {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for _, ss := range s.m {
		if id != "" && ss.Device.ID() == id && s.expired(ss, now) == "" {
			return ss
		}
	}
	return nil
}

// Left returns how long a session lasts when it is not used any more, and
// whether using it helps: not when its maximum duration ends it.
func (s *Sessions) Left(ss *ServerSession) (left time.Duration, extends bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	left = Forever
	if s.Idle > 0 {
		left = s.Idle - now.Sub(ss.lastSeen)
	}
	if s.Max > 0 {
		if m := s.Max - now.Sub(ss.created); m <= left {
			return m, false
		}
	}
	return left, true
}

// Info describes a session for a list.
type Info struct {
	ID string
	Login
	Created, LastSeen time.Time
	Bound             bool // to its device
}

// List returns the live sessions, the most recently used first.
func (s *Sessions) List() []Info {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	var out []Info
	for _, ss := range s.m {
		if s.expired(ss, now) == "" {
			out = append(out, Info{ID: ss.ID, Login: ss.Login, Created: ss.created, LastSeen: ss.lastSeen, Bound: ss.Device.ID() != ""})
		}
	}
	slices.SortFunc(out, func(a, b Info) int { return b.LastSeen.Compare(a.LastSeen) })
	return out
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
// Reset, or Forgive when another attempt under the same key may be meant
// for something else; when the attempt turned out to be none, Forgive.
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
