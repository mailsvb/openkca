package acmeserver

import (
	"crypto/rand"
	"encoding/base64"
	"sync"
	"time"
)

const (
	nonceLifetime = time.Hour
	maxNonces     = 50_000
)

// nonces are the replay nonces handed out and not used yet (RFC 8555, 6.5).
// They live in memory: after a restart clients are told to fetch a new one
// (badNonce), which they do on their own. When there are too many, the
// oldest go first.
type nonces struct {
	mu    sync.Mutex
	valid map[string]time.Time
	queue []string // in the order they were made, used ones included
}

func (n *nonces) make(now time.Time) string {
	b := make([]byte, 16)
	rand.Read(b)
	s := base64.RawURLEncoding.EncodeToString(b)
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.valid == nil {
		n.valid = map[string]time.Time{}
	}
	for len(n.queue) > 0 {
		old := n.queue[0]
		made, unused := n.valid[old]
		if unused && len(n.queue) < maxNonces && now.Sub(made) < nonceLifetime {
			break
		}
		delete(n.valid, old)
		n.queue = n.queue[1:]
	}
	n.valid[s] = now
	n.queue = append(n.queue, s)
	return s
}

// use reports whether s was handed out, is fresh and not used yet, and uses
// it up.
func (n *nonces) use(s string, now time.Time) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	made, ok := n.valid[s]
	delete(n.valid, s)
	return ok && now.Sub(made) < nonceLifetime
}
