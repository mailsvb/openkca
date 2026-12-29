// Package approval holds one-time permissions: the user proves who they
// are for one named action, and the token they get allows it once.
package approval

import (
	"crypto/rand"
	"sync"
	"time"
)

// For is how long an approval waits to be used (a variable for tests).
var For = 2 * time.Minute

// approval allows one action once.
type approval struct {
	action string
	until  time.Time
}

// Set holds the approvals of a session. Its zero value is ready to use.
type Set struct {
	mu sync.Mutex
	m  map[string]approval // by token
}

// Approve records that the user just proved who they are for action, and
// returns the token that allows it once. Only who gets the token can use
// it: another browser with a copy of the session cookie cannot, nor can the
// token be used for another action.
func (s *Set) Approve(action string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for t, a := range s.m {
		if !now.Before(a.until) {
			delete(s.m, t)
		}
	}
	if s.m == nil {
		s.m = map[string]approval{}
	}
	token := rand.Text()
	s.m[token] = approval{action, now.Add(For)}
	return token
}

// TakeApproval uses token up and reports whether it allowed action.
func (s *Set) TakeApproval(token, action string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.m[token]
	delete(s.m, token)
	return ok && a.action == action && time.Now().Before(a.until)
}
