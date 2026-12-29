package session

import (
	"crypto/rand"
	"time"
)

// ApproveFor is how long an approval waits to be used (a variable for
// tests).
var ApproveFor = 2 * time.Minute

// approval allows one action once.
type approval struct {
	action string
	until  time.Time
}

// Approve records that the user just proved an unlock method for action,
// and returns the token that allows it once. Only who gets the token can
// use it: another browser with a copy of the session cookie cannot, nor
// can the token be used for another action.
func (s *Session) Approve(action string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for t, a := range s.approvals {
		if !now.Before(a.until) {
			delete(s.approvals, t)
		}
	}
	if s.approvals == nil {
		s.approvals = map[string]approval{}
	}
	token := rand.Text()
	s.approvals[token] = approval{action, now.Add(ApproveFor)}
	return token
}

// TakeApproval uses token up and reports whether it allowed action.
func (s *Session) TakeApproval(token, action string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.approvals[token]
	delete(s.approvals, token)
	return ok && a.action == action && time.Now().Before(a.until)
}
