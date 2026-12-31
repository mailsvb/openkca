package acmeserver

import (
	"crypto/ecdsa"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNonces(t *testing.T) {
	t.Parallel()
	var n, other nonces
	now := time.Now()
	a, b := n.make(now), n.make(now)
	if a == b || !n.use(a, now) || n.use(a, now) {
		t.Error("a nonce works exactly once")
	}
	changed := "A" + b[1:]
	if b[0] == 'A' {
		changed = "B" + b[1:]
	}
	for _, s := range []string{"", "AAAA", b + "A", b[:len(b)-1], changed, other.make(now), strings.Repeat("A", len(b))} {
		if n.use(s, now) {
			t.Errorf("%q works", s)
		}
	}
	if !n.use(b, now.Add(nonceLifetime-time.Second)) {
		t.Error("a nonce does not work for its whole lifetime")
	}
	if c := n.make(now); n.use(c, now.Add(nonceLifetime)) {
		t.Error("an old nonce works")
	}
}

// TestNoncesForgotten checks that used nonces do not stay in memory, and
// that none of them works again.
func TestNoncesForgotten(t *testing.T) {
	t.Parallel()
	var n nonces
	start := time.Now()
	var used []string
	for i := range 3 * 60 {
		now := start.Add(time.Duration(i) * time.Minute)
		s := n.make(now)
		if !n.use(s, now) {
			t.Fatalf("nonce of minute %d refused", i)
		}
		used = append(used, s)
		for _, s := range used {
			if n.use(s, now) {
				t.Fatalf("a used nonce works again in minute %d", i)
			}
		}
	}
	if limit := int(nonceLifetime/time.Minute) + 2; len(n.used) > limit || n.count > limit {
		t.Errorf("%d used nonces of %d minutes kept", n.count, len(n.used))
	}
}

// TestNoncesFull uses more nonces than are kept.
func TestNoncesFull(t *testing.T) {
	t.Parallel()
	var n nonces
	start := time.Now()
	early, unused := n.make(start), n.make(start)
	if !n.use(early, start) {
		t.Fatal("first nonce refused")
	}
	later := start.Add(time.Minute)
	first := n.make(later)
	n.use(first, later)
	for range maxUsedNonces - 2 {
		n.use(n.make(later), later)
	}
	if n.count != maxUsedNonces {
		t.Fatalf("%d used nonces", n.count)
	}
	last := start.Add(2 * time.Minute)
	if s := n.make(last); !n.use(s, last) {
		t.Error("a new nonce is refused when many were used")
	}
	if n.count > maxUsedNonces {
		t.Errorf("%d used nonces kept", n.count)
	}
	if n.use(early, last) || n.use(first, last) {
		t.Error("a used nonce works again")
	}
	if n.use(unused, last) {
		t.Error("a nonce of a forgotten minute works")
	}
	if n.floor != 1 {
		t.Errorf("nonces from before minute %d are refused, want 1", n.floor)
	}
}

func TestNonceUsedInParallel(t *testing.T) {
	t.Parallel()
	var n nonces
	s := n.make(time.Now())
	var ok atomic.Int32
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			if n.use(s, time.Now()) {
				ok.Add(1)
			}
		})
	}
	wg.Wait()
	if ok.Load() != 1 {
		t.Errorf("one nonce worked %d times", ok.Load())
	}
}

// TestNoncesFetched checks that clients fetching nonces take nothing away
// from another client.
func TestNoncesFetched(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	c := f.registered()
	l, err := f.d.Handle.DB.ACME().Accounts(t.Context(), f.c.ID)
	if err != nil || len(l) != 1 {
		t.Fatal(l, err)
	}
	kid, nonce := f.url("acct/"+l[0].UUID), f.nonce()
	for i := range 60_000 {
		if i%maxRequests == 0 {
			f.ip.Store("198.51.100." + strconv.Itoa(i/maxRequests))
		}
		w := httptest.NewRecorder()
		if f.h.ServeHTTP(w, httptest.NewRequest(http.MethodHead, "/acme/web/new-nonce", nil)); w.Code != http.StatusOK {
			t.Fatalf("request %d: %d", i, w.Code)
		}
	}
	f.ip.Store("192.0.2.1")
	if a := f.post(kid, sign(c.Key.(*ecdsa.PrivateKey), map[string]any{"alg": "ES256", "kid": kid, "nonce": nonce, "url": kid}, "")); a.status != http.StatusOK {
		t.Errorf("a nonce from before: %d %s", a.status, a.body)
	}
	if f.h.nonces.count > 10 {
		t.Errorf("%d nonces kept", f.h.nonces.count)
	}
}

func TestRequestLimit(t *testing.T) {
	t.Parallel()
	var l requestLimit
	now := time.Now()
	for i := range maxRequests {
		if l.take("a", now) > 0 {
			t.Fatalf("request %d refused", i)
		}
	}
	if w := l.take("a", now); w <= 0 || w > time.Second {
		t.Errorf("wait %v after all requests", w)
	}
	if l.take("b", now) > 0 {
		t.Error("another client is refused")
	}
	// Half of them are back after half a minute, but never more than all.
	now = now.Add(30 * time.Second)
	n := 0
	for l.take("a", now) == 0 {
		n++
	}
	if n < maxRequests/2-1 || n > maxRequests/2+1 {
		t.Errorf("%d requests after half a minute", n)
	}
	l.sweep(now)
	if _, ok := l.left["b"]; ok || len(l.left) != 1 {
		t.Errorf("kept %v", l.left)
	}
	now = now.Add(time.Hour)
	for n = 0; l.take("a", now) == 0; n++ {
	}
	if n != maxRequests {
		t.Errorf("%d requests after an hour", n)
	}
	l.sweep(now.Add(time.Minute + time.Second))
	if len(l.left) != 0 {
		t.Errorf("kept %v", l.left)
	}
}

// TestTooManyRequests counts all requests of an address, or of a /64 of
// IPv6, whatever they ask for.
func TestTooManyRequests(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	get := func(ip, path string) *httptest.ResponseRecorder {
		f.ip.Store(ip)
		w := httptest.NewRecorder()
		f.h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/acme/web/"+path, nil))
		return w
	}
	for i := range maxRequests {
		if w := get("2001:db8::"+strconv.Itoa(i%10), []string{"directory", "new-nonce", "nothing"}[i%3]); w.Code == http.StatusTooManyRequests {
			t.Fatalf("request %d refused", i)
		}
	}
	// The allowance comes back while the test runs: a few more may pass.
	var w *httptest.ResponseRecorder
	for range maxRequests {
		if w = get("2001:db8::a", "directory"); w.Code == http.StatusTooManyRequests {
			break
		}
	}
	if w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), "urn:ietf:params:acme:error:rateLimited") ||
		w.Header().Get("Retry-After") != "1" || w.Header().Get("Replay-Nonce") == "" {
		t.Errorf("too many requests: %d %v %s", w.Code, w.Header(), w.Body)
	}
	if w := get("2001:db8:1::1", "directory"); w.Code != http.StatusOK {
		t.Errorf("another network: %d", w.Code)
	}
}
