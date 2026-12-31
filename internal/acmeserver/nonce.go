package acmeserver

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"sync"
	"time"
)

const (
	nonceLifetime = time.Hour
	maxUsedNonces = 200_000
)

// A nonce is the time it was made, random bytes and a MAC over both.
const (
	nonceTime   = 8
	nonceRandom = 16
	nonceMAC    = 16
)

var nonceB64 = base64.RawURLEncoding.Strict()

// nonces makes the replay nonces and knows which ones were used (RFC 8555,
// 6.5). A nonce proves by itself that it comes from here, so handing one out
// takes no memory, however many a client asks for. The key lives as long as
// the process: after a restart clients are told to fetch a new nonce
// (badNonce), which they do on their own.
//
// Used nonces are kept until they are too old to be accepted anyway, by the
// minute they were made in. When there are too many, those of the oldest
// minute are forgotten and no nonce made up to then is accepted any more, so
// that none ever works twice.
type nonces struct {
	mu    sync.Mutex
	key   []byte
	start time.Time // times count from here, on the monotonic clock
	used  map[int64]map[[nonceRandom]byte]struct{}
	count int   // of all minutes of used
	floor int64 // nonces made in an earlier minute are refused
}

// since is the time from the first use of n to now. n.mu must be held.
func (n *nonces) since(now time.Time) time.Duration {
	if n.key == nil {
		n.key = make([]byte, 32)
		rand.Read(n.key)
		n.start = now
		n.used = map[int64]map[[nonceRandom]byte]struct{}{}
	}
	return max(0, now.Sub(n.start))
}

func (n *nonces) mac(b []byte) []byte {
	m := hmac.New(sha256.New, n.key)
	m.Write(b)
	return m.Sum(nil)[:nonceMAC]
}

func (n *nonces) make(now time.Time) string {
	n.mu.Lock()
	at := n.since(now)
	n.mu.Unlock()
	b := binary.BigEndian.AppendUint64(make([]byte, 0, nonceTime+nonceRandom+nonceMAC), uint64(at))
	b = b[:nonceTime+nonceRandom]
	rand.Read(b[nonceTime:])
	return nonceB64.EncodeToString(append(b, n.mac(b)...))
}

// use reports whether s was handed out, is fresh and not used yet, and uses
// it up.
func (n *nonces) use(s string, now time.Time) bool {
	b, err := nonceB64.DecodeString(s)
	if err != nil || len(b) != nonceTime+nonceRandom+nonceMAC {
		return false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	at := n.since(now)
	body := b[:nonceTime+nonceRandom]
	if !hmac.Equal(n.mac(body), b[len(body):]) {
		return false
	}
	made := time.Duration(binary.BigEndian.Uint64(body))
	minute := int64(made / time.Minute)
	n.forget(at)
	if at-made >= nonceLifetime || minute < n.floor {
		return false
	}
	id := [nonceRandom]byte(body[nonceTime:])
	if _, ok := n.used[minute][id]; ok {
		return false
	}
	for n.count >= maxUsedNonces {
		oldest := minute
		for m := range n.used {
			oldest = min(oldest, m)
		}
		n.drop(oldest)
		if minute < n.floor {
			return false
		}
	}
	if n.used[minute] == nil {
		n.used[minute] = map[[nonceRandom]byte]struct{}{}
	}
	n.used[minute][id] = struct{}{}
	n.count++
	return true
}

// forget drops the minutes whose nonces have all expired by at.
func (n *nonces) forget(at time.Duration) {
	for m := range n.used {
		if at-time.Duration(m+1)*time.Minute >= nonceLifetime {
			n.drop(m)
		}
	}
}

// drop forgets the used nonces of a minute and refuses all made until its
// end.
func (n *nonces) drop(minute int64) {
	n.count -= len(n.used[minute])
	delete(n.used, minute)
	n.floor = max(n.floor, minute+1)
}
