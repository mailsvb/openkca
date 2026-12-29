// Package dbsc binds a session to the device it was started on, with
// Device Bound Session Credentials (W3C, https://w3c.github.io/webappsec-dbsc/).
//
// After a login the browser makes a key pair in the device's secure
// hardware and registers its public key. From then on a request needs a
// second, short-lived cookie next to the session's own, and the browser gets
// a new one only by signing a challenge. The key cannot leave the device:
// stolen cookies are useless elsewhere after CookieLife.
//
// A browser without DBSC never registers, and its session stays unbound.
package dbsc

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/mailsvb/openkca/internal/acme"
)

// Algorithms are the signature algorithms the browser may choose from: a
// TPM can always do one of them.
var Algorithms = []string{"ES256", "RS256"}

const (
	// CookieLife is how long the browser may use a cookie before it has to
	// prove the key again. Chrome renews it in the last 2 minutes of use, and
	// signs only about 6 times in 9 minutes for all sessions of a site
	// together: with much shorter cookies users would have to sign in again.
	CookieLife = 10 * time.Minute
	// late is how much longer the server takes a cookie: one sent in its last
	// moment is still on its way.
	late = 30 * time.Second
	// inFlight is how long after the registration requests without the cookie
	// are taken at most: they were sent before the browser had it. It ends
	// with the first request that has the cookie.
	inFlight = 15 * time.Second
	// challengeLife is how long a challenge can be answered. Making the key
	// can take a few seconds.
	challengeLife = 2 * time.Minute
	// maxChallenges are open at a time for one session.
	maxChallenges = 16
)

// Errors of a proof.
var (
	// ErrChallenge: the challenge is not known (any more). That happens to an
	// honest browser too, when two refreshes meet or an answer was lost: it
	// gets a new one.
	ErrChallenge = errors.New("the challenge is not known")
	// ErrProof: the proof is not from the device.
	ErrProof = errors.New("the proof is not valid")
)

// Binding is the device of one session. The zero value is not bound.
type Binding struct {
	mu         sync.Mutex
	id         string // what the browser calls the binding, "" while not bound
	key        *acme.JWK
	grace      time.Time            // until when requests without the cookie are taken
	offered    map[string]time.Time // challenges to register with
	challenges map[string]time.Time // challenges to refresh with
	cookies    map[[32]byte]time.Time
	refused    []string
}

// Offer returns the challenge to register a device with.
func (b *Binding) Offer() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return challenge(&b.offered)
}

// Register binds the session to the key in proof, a token signed with it
// that answers a challenge of Offer. It returns the browser's first cookie.
// A session is bound once: another device cannot take it over.
func (b *Binding) Register(proof string) (cookie string, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.id != "" {
		return "", fmt.Errorf("%w: the session is bound already", ErrProof)
	}
	j, err := acme.ParseCompact(proof)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrProof, err)
	}
	if j.JWK == nil || !slices.Contains(Algorithms, j.Alg) {
		return "", fmt.Errorf("%w: no key for an algorithm offered", ErrProof)
	}
	key, err := acme.ParseJWK(j.JWK)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrProof, err)
	}
	if err := check(j, key, b.offered); err != nil {
		return "", err
	}
	b.id, b.key, b.grace, b.offered = rand.Text(), key, time.Now().Add(inFlight), nil
	return b.newCookie(), nil
}

// Challenge returns a challenge to refresh the cookie with.
func (b *Binding) Challenge() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return challenge(&b.challenges)
}

// Refresh returns a new cookie for proof, a token signed with the device's
// key that answers a challenge of Challenge. The cookies before it stay
// good for their time, as requests with them may be on their way.
func (b *Binding) Refresh(proof string) (cookie string, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.id == "" {
		return "", fmt.Errorf("%w: the session is not bound", ErrProof)
	}
	j, err := acme.ParseCompact(proof)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrProof, err)
	}
	if err := check(j, b.key, b.challenges); err != nil {
		return "", err
	}
	return b.newCookie(), nil
}

// ID is what the browser calls the binding, "" while there is none. It is
// no secret, but only this browser is told.
func (b *Binding) ID() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.id
}

// Allows reports whether a request with this cookie ("" for none) may use
// the session: any may while it is not bound.
func (b *Binding) Allows(cookie string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.id == "" {
		return true
	}
	now := time.Now()
	if cookie == "" {
		return now.Before(b.grace)
	}
	until, ok := b.cookies[sha256.Sum256([]byte(cookie))]
	if !ok || !now.Before(until) {
		return false
	}
	b.grace = time.Time{}
	return true
}

// Refused notes that a request from client was not allowed, and reports
// whether it is the first one from there: enough to report it once.
func (b *Binding) Refused(client string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if slices.Contains(b.refused, client) || len(b.refused) >= 20 {
		return false
	}
	b.refused = append(b.refused, client)
	return true
}

// newCookie makes a cookie, new every time: a browser takes the same value
// again for a refresh that failed. Only its hash is kept.
func (b *Binding) newCookie() string {
	now := time.Now()
	for h, until := range b.cookies {
		if !now.Before(until) {
			delete(b.cookies, h)
		}
	}
	if b.cookies == nil {
		b.cookies = map[[32]byte]time.Time{}
	}
	c := rand.Text()
	b.cookies[sha256.Sum256([]byte(c))] = now.Add(CookieLife + late)
	return c
}

// challenge adds a new challenge to open and returns it.
func challenge(open *map[string]time.Time) string {
	now, oldest := time.Now(), ""
	for c, until := range *open {
		switch {
		case !now.Before(until):
			delete(*open, c)
		case oldest == "" || until.Before((*open)[oldest]):
			oldest = c
		}
	}
	if len(*open) >= maxChallenges {
		delete(*open, oldest)
	}
	if *open == nil {
		*open = map[string]time.Time{}
	}
	c := rand.Text()
	(*open)[c] = now.Add(challengeLife)
	return c
}

// check verifies a proof and uses its challenge up. The signature comes
// first: only the device learns that a challenge is not known. Other claims
// than the challenge are not looked at, as browsers differ in them.
func check(j *acme.JWS, key *acme.JWK, open map[string]time.Time) error {
	if err := j.Verify(key); err != nil {
		return fmt.Errorf("%w: %w", ErrProof, err)
	}
	var claims struct {
		JTI string `json:"jti"`
	}
	if err := json.Unmarshal(j.Payload, &claims); err != nil {
		return fmt.Errorf("%w: malformed claims", ErrProof)
	}
	until, ok := open[claims.JTI]
	delete(open, claims.JTI)
	if !ok || !time.Now().Before(until) {
		return ErrChallenge
	}
	return nil
}
