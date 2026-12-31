package acmeserver

import (
	"sync"
	"time"
)

// maxRequests is how many requests a client address may make per minute. A
// certificate takes a client about ten to twenty of them.
const maxRequests = 600

// requestLimit limits the requests per client address: each may make
// maxRequests at once and gets them back evenly over a minute.
type requestLimit struct {
	mu   sync.Mutex
	left map[string]allowance
}

type allowance struct {
	requests float64
	at       time.Time // when requests was right
}

func (a allowance) now(now time.Time) float64 {
	return min(maxRequests, a.requests+max(0, now.Sub(a.at).Minutes())*maxRequests)
}

// take counts a request. When the client has none left it returns how long
// it must wait for the next one, else 0.
func (l *requestLimit) take(client string, now time.Time) (wait time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	left := float64(maxRequests)
	if a, ok := l.left[client]; ok {
		left = a.now(now)
	}
	if left < 1 {
		return time.Duration((1 - left) / maxRequests * float64(time.Minute))
	}
	if l.left == nil {
		l.left = map[string]allowance{}
	}
	l.left[client] = allowance{left - 1, now}
	return 0
}

// sweep forgets the clients that have all their requests back.
func (l *requestLimit) sweep(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for c, a := range l.left {
		if a.now(now) >= maxRequests {
			delete(l.left, c)
		}
	}
}
