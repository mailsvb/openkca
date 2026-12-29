package acmeserver

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	client "golang.org/x/crypto/acme"

	"github.com/mailsvb/openkca/internal/acme"
	"github.com/mailsvb/openkca/internal/acme/acmetest"
	"github.com/mailsvb/openkca/internal/db"
)

// checked is a fixture whose worker runs, with a DNS server and hosts of
// its own.
func checked(t *testing.T, mod func(*acme.Config)) (*fixture, *acmetest.DNS, *acmetest.Hosts) {
	t.Helper()
	d, hosts := acmetest.NewDNS(t), &acmetest.Hosts{}
	f := newFixture(t, func(c *acme.Config) {
		c.DNS, c.SystemDNS = []string{d.Addr}, false
		if mod != nil {
			mod(c)
		}
	})
	f.h.dial = hosts.Dial
	f.h.timing = func(acme.Config) timing { return timing{100 * time.Millisecond, 3 * time.Second, time.Minute} }
	return f, d, hosts
}

// run starts the worker and returns what stops it.
func (f *fixture) run() (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.h.Run(ctx); close(done) }()
	stop = func() { cancel(); <-done }
	f.t.Cleanup(stop)
	return stop
}

func challenge(t *testing.T, z *client.Authorization, typ string) *client.Challenge {
	t.Helper()
	for _, c := range z.Challenges {
		if c.Type == typ {
			return c
		}
	}
	t.Fatalf("no %s challenge for %s", typ, z.Identifier.Value)
	return nil
}

func fast(c *client.Client) *client.Client {
	c.RetryBackoff = func(int, *http.Request, *http.Response) time.Duration { return 50 * time.Millisecond }
	return c
}

// TestAllChallenges gets one certificate for four names, each proven in
// another way, with no help by hand.
func TestAllChallenges(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	f, d, hosts := checked(t, nil)
	f.run()
	c := fast(f.registered())
	o, err := c.AuthorizeOrder(ctx, append(client.DomainIDs("web.internal", "alpn.internal", "*.wild.internal"), client.IPIDs("10.0.0.7")...))
	if err != nil {
		t.Fatal(err)
	}
	answer := func(body string) string {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(body)) }))
		t.Cleanup(s.Close)
		return s.Listener.Addr().String()
	}
	for _, u := range o.AuthzURLs {
		z, err := c.GetAuthorization(ctx, u)
		if err != nil {
			t.Fatal(err)
		}
		var ch *client.Challenge
		switch name := z.Identifier.Value; name {
		case "web.internal", "10.0.0.7":
			ch = challenge(t, z, "http-01")
			body, _ := c.HTTP01ChallengeResponse(ch.Token)
			d.Address("web.internal", "10.0.0.1")
			hosts.Set(map[string]string{"web.internal": "10.0.0.1:80", "10.0.0.7": "10.0.0.7:80"}[name], answer(body))
		case "wild.internal":
			ch = challenge(t, z, "dns-01")
			if len(z.Challenges) != 1 {
				t.Errorf("a wildcard is offered %d challenges", len(z.Challenges))
			}
			v, _ := c.DNS01ChallengeRecord(ch.Token)
			d.TXT("_acme-challenge.wild.internal", v)
		case "alpn.internal":
			ch = challenge(t, z, "tls-alpn-01")
			crt, err := c.TLSALPN01ChallengeCert(ch.Token, name)
			if err != nil {
				t.Fatal(err)
			}
			l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{crt}, NextProtos: []string{"acme-tls/1"}})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { l.Close() })
			go func() {
				for {
					c, err := l.Accept()
					if err != nil {
						return
					}
					c.(*tls.Conn).Handshake()
					c.Close()
				}
			}()
			d.Address(name, "10.0.0.2")
			hosts.Set("10.0.0.2:443", l.Addr().String())
		}
		if _, err := c.Accept(ctx, ch); err != nil {
			t.Fatal(err)
		}
		if z, err = c.WaitAuthorization(ctx, u); err != nil || z.Status != client.StatusValid {
			t.Fatalf("%s: %v", z.Identifier.Value, err)
		}
	}
	if o, err = c.WaitOrder(ctx, o.URI); err != nil {
		t.Fatal(err)
	}
	tpl := x509.CertificateRequest{DNSNames: []string{"web.internal", "alpn.internal", "*.wild.internal"}, IPAddresses: []net.IP{net.ParseIP("10.0.0.7")}}
	chain, _, err := c.CreateOrderCert(ctx, o.FinalizeURL, csr(t, ecKey(t), tpl), true)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(chain[0])
	if len(leaf.DNSNames) != 3 || len(leaf.IPAddresses) != 1 {
		t.Errorf("certificate for %v %v", leaf.DNSNames, leaf.IPAddresses)
	}
	s := f.stored(o.URI)
	for _, z := range s.Authorizations {
		if z.Method == "" || z.Method == db.ACMEManual || z.Validated.IsZero() {
			t.Errorf("%s: method %q", z.Name.Value, z.Method)
		}
	}
}

// begin orders a certificate for name and has its dns-01 challenge checked.
func begin(ctx context.Context, t *testing.T, c *client.Client, name string) (*client.Order, *client.Challenge) {
	t.Helper()
	o, err := c.AuthorizeOrder(ctx, client.DomainIDs(name))
	if err != nil {
		t.Fatal(err)
	}
	z, err := c.GetAuthorization(ctx, o.AuthzURLs[0])
	if err != nil {
		t.Fatal(err)
	}
	ch := challenge(t, z, "dns-01")
	if ch, err = c.Accept(ctx, ch); err != nil || ch.Status != "processing" {
		t.Fatalf("accepted challenge: %+v %v", ch, err)
	}
	return o, ch
}

// dns01 is the stored dns-01 challenge of an order for one name.
func (f *fixture) dns01(o *client.Order) *db.ACMEChallenge {
	f.t.Helper()
	for _, c := range f.stored(o.URI).Authorizations[0].Challenges {
		if c.Type == "dns-01" {
			return c
		}
	}
	f.t.Fatal("no dns-01 challenge")
	return nil
}

// until waits for something to become true.
func until(t *testing.T, what string, fn func() bool) {
	t.Helper()
	for end := time.Now().Add(time.Minute); !fn(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("timed out: %s", what)
		}
	}
}

// TestCheckRetried: a failing check is repeated in rounds. The order stays
// open, and what is there later is found in a later round. How long a round
// lasts is set as the test goes on, so that it does not matter how fast the
// machine is.
func TestCheckRetried(t *testing.T) {
	t.Parallel()
	// Over before the worker's tick, which would hide a timer that is missing.
	ctx, cancel := context.WithTimeout(context.Background(), tickInterval-5*time.Second)
	defer cancel()
	f, d, _ := checked(t, nil)
	var now atomic.Pointer[timing]
	f.h.timing = func(acme.Config) timing { return *now.Load() }

	// A round that does not end: a record that comes later is found in it.
	now.Store(&timing{100 * time.Millisecond, time.Hour, time.Hour})
	f.run()
	c := fast(f.registered())
	soon, ch := begin(ctx, t, c, "soon.internal")
	late, _ := begin(ctx, t, c, "late.internal")
	until(t, "two tries in the first round", func() bool { return len(f.dns01(soon).Tries) >= 2 && len(f.dns01(late).Tries) >= 2 })
	v, _ := c.DNS01ChallengeRecord(ch.Token)
	d.TXT("_acme-challenge.soon.internal", v)
	until(t, "the check of the first round", func() bool { return f.dns01(soon).Status == db.ACMEValid })
	if s := f.dns01(soon); len(s.Tries) < 3 || len(s.Tries[0].Steps) == 0 {
		t.Errorf("record in the first round: %+v", s)
	}
	if s := f.dns01(late); s.Status != db.ACMEProcessing || s.Round.IsZero() {
		t.Errorf("in the first round: %+v", s)
	}

	// The round ends with the next try; the one after it is an hour away.
	now.Store(&timing{100 * time.Millisecond, 0, time.Hour})
	until(t, "the end of the first round", func() bool { return f.dns01(late).Round.IsZero() })
	s := f.dns01(late)
	if wait := time.Until(s.NextTry); s.Status != db.ACMEProcessing || wait < 50*time.Minute || wait > time.Hour {
		t.Errorf("between two rounds: %s, next try in %s", s.Status, wait)
	}
	if o, err := c.GetOrder(ctx, late.URI); err != nil || o.Status != client.StatusPending {
		t.Errorf("the order of a failing check: %+v %v", o, err)
	}
	z, err := c.GetAuthorization(ctx, late.AuthzURLs[0])
	if err != nil || z.Status != client.StatusPending {
		t.Errorf("a failing authorization: %+v %v", z, err)
	} else if got := challenge(t, z, "dns-01"); got.Status != "processing" || got.Error == nil || !strings.Contains(got.Error.Error(), "no TXT record") {
		t.Errorf("a failing challenge: %+v", got)
	}
	time.Sleep(300 * time.Millisecond)
	if got := f.dns01(late); !got.NextTry.Equal(s.NextTry) {
		t.Errorf("a try between two rounds: %+v", got)
	}

	// The next round begins without anyone asking for it.
	now.Store(&timing{100 * time.Millisecond, 0, time.Second})
	next, ch := begin(ctx, t, c, "next.internal")
	until(t, "the end of a first round", func() bool { s := f.dns01(next); return len(s.Tries) > 0 && s.Round.IsZero() })
	v, _ = c.DNS01ChallengeRecord(ch.Token)
	d.TXT("_acme-challenge.next.internal", v)
	if z, err := c.WaitAuthorization(ctx, next.AuthzURLs[0]); err != nil || z.Status != client.StatusValid {
		t.Errorf("record in a later round: %+v %v", z, err)
	}
}

// TestCheckInAdvance proves a name before the order, which is ready at once.
func TestCheckInAdvance(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	f, d, _ := checked(t, func(c *acme.Config) { c.ProofHours = 48 })
	f.run()
	c := fast(f.registered())
	z, err := c.Authorize(ctx, "a.internal")
	if err != nil {
		t.Fatal(err)
	}
	ch := challenge(t, z, "dns-01")
	v, _ := c.DNS01ChallengeRecord(ch.Token)
	d.TXT("_acme-challenge.a.internal", v)
	if _, err := c.Accept(ctx, ch); err != nil {
		t.Fatal(err)
	}
	if z, err = c.WaitAuthorization(ctx, z.URI); err != nil || z.Status != client.StatusValid || time.Until(z.Expires) < 47*time.Hour {
		t.Fatalf("authorization: %+v %v", z, err)
	}
	o, err := c.AuthorizeOrder(ctx, client.DomainIDs("a.internal"))
	if err != nil || o.Status != client.StatusReady {
		t.Fatalf("order: %+v %v", o, err)
	}
	if _, _, err := c.CreateOrderCert(ctx, o.FinalizeURL, csr(t, ecKey(t), x509.CertificateRequest{DNSNames: []string{"a.internal"}}), true); err != nil {
		t.Error(err)
	}
}

// TestCheckAskedAgain: between two rounds the client can have the next one
// begin at once; a running round is not extended.
func TestCheckAskedAgain(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	f, d, _ := checked(t, nil)
	f.h.timing = func(acme.Config) timing { return timing{100 * time.Millisecond, 3 * time.Second, time.Hour} }
	f.run()
	c := fast(f.registered())
	o, ch := begin(ctx, t, c, "a.internal")
	round := f.dns01(o).Round
	time.Sleep(1100 * time.Millisecond)
	if _, err := c.Accept(ctx, ch); err != nil {
		t.Fatal(err)
	}
	if got := f.dns01(o).Round; !got.Equal(round) {
		t.Errorf("the running round began at %s, now at %s", round, got)
	}
	until(t, "the end of the round", func() bool { return f.dns01(o).Round.IsZero() })
	v, _ := c.DNS01ChallengeRecord(ch.Token)
	d.TXT("_acme-challenge.a.internal", v)
	if _, err := c.Accept(ctx, ch); err != nil {
		t.Fatal(err)
	}
	if z, err := c.WaitAuthorization(ctx, o.AuthzURLs[0]); err != nil || z.Status != client.StatusValid {
		t.Errorf("asked again: %+v %v", z, err)
	}
}

// TestChecksEndWithOrder: once an order has expired its checks stop.
func TestChecksEndWithOrder(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	f, _, _ := checked(t, nil)
	f.run()
	o, _ := begin(ctx, t, fast(f.registered()), "a.internal")
	until(t, "the first try", func() bool { return len(f.dns01(o).Tries) > 0 })
	if _, err := f.d.Handle.DB.SQL.Exec("UPDATE acme_orders SET expires='2020-01-01T00:00:00Z'"); err != nil {
		t.Fatal(err)
	}
	f.h.expire(ctx)
	time.Sleep(200 * time.Millisecond) // a check that ran may still end
	n := len(f.dns01(o).Tries)
	time.Sleep(500 * time.Millisecond)
	if s := f.stored(o.URI); s.Status != db.ACMEInvalid || f.dns01(o).Status != db.ACMEInvalid || len(f.dns01(o).Tries) != n {
		t.Errorf("expired: order %s, challenge %s, %d more tries", s.Status, f.dns01(o).Status, len(f.dns01(o).Tries)-n)
	}
}

// TestChecksPerAccount: an account with many names whose hosts do not
// answer leaves room for the others. Its connections hang until the end of
// the test, however slow the machine is: had the other account to wait for
// one of its checks to end, more than maxPerAccount would hang by then.
func TestChecksPerAccount(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	f, d, hosts := checked(t, nil)
	var mu sync.Mutex
	open := 0
	release := make(chan struct{})
	defer close(release)
	f.h.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if !strings.HasPrefix(addr, "10.0.9.") {
			return hosts.Dial(ctx, network, addr)
		}
		mu.Lock()
		open++
		mu.Unlock()
		<-release
		return nil, errors.New("no answer")
	}
	busy := fast(f.registered())
	for i := range 2 * maxChecks {
		o, err := busy.AuthorizeOrder(ctx, client.IPIDs("10.0.9."+strconv.Itoa(i+1)))
		if err != nil {
			t.Fatal(err)
		}
		z, err := busy.GetAuthorization(ctx, o.AuthzURLs[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := busy.Accept(ctx, challenge(t, z, "http-01")); err != nil {
			t.Fatal(err)
		}
	}
	f.run()
	until(t, "the checks of the busy account", func() bool { mu.Lock(); defer mu.Unlock(); return open >= maxPerAccount })
	c := fast(f.registered())
	o, ch := begin(ctx, t, c, "a.internal")
	v, _ := c.DNS01ChallengeRecord(ch.Token)
	d.TXT("_acme-challenge.a.internal", v)
	if z, err := c.WaitAuthorization(ctx, o.AuthzURLs[0]); err != nil || z.Status != client.StatusValid {
		t.Errorf("the other account: %+v %v", z, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if open != maxPerAccount {
		t.Errorf("%d checks of the busy account hang, want %d", open, maxPerAccount)
	}
}

// TestCheckAfterRestart: a check asked for while nothing ran, or that
// was cut off, is made when the worker starts again.
func TestCheckAfterRestart(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	f, d, _ := checked(t, nil)
	stop := f.run()
	c := fast(f.registered())
	o, err := c.AuthorizeOrder(ctx, client.DomainIDs("a.internal"))
	if err != nil {
		t.Fatal(err)
	}
	z, _ := c.GetAuthorization(ctx, o.AuthzURLs[0])
	ch := challenge(t, z, "dns-01")
	if _, err := c.Accept(ctx, ch); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	stop()
	if s := f.stored(o.URI); s.Status != db.ACMEPending {
		t.Fatalf("stopping OpenKCA closed the order: %+v", s)
	}
	v, _ := c.DNS01ChallengeRecord(ch.Token)
	d.TXT("_acme-challenge.a.internal", v)
	f.run()
	if z, err := c.WaitAuthorization(ctx, o.AuthzURLs[0]); err != nil || z.Status != client.StatusValid {
		t.Errorf("after the restart: %+v %v", z, err)
	}
}

// TestWaitingCheckAfterRestart: a check that waits for its next try while
// OpenKCA restarts is made when it is due, not at the next look around.
func TestWaitingCheckAfterRestart(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	f, d, _ := checked(t, nil)
	c := fast(f.registered())
	o, err := c.AuthorizeOrder(ctx, client.DomainIDs("a.internal"))
	if err != nil {
		t.Fatal(err)
	}
	z, _ := c.GetAuthorization(ctx, o.AuthzURLs[0])
	ch := challenge(t, z, "dns-01")
	if _, err := c.Accept(ctx, ch); err != nil {
		t.Fatal(err)
	}
	s := f.stored(o.URI)
	for _, x := range s.Authorizations[0].Challenges {
		if x.Type == "dns-01" {
			x.NextTry = time.Now().Add(2 * time.Second)
			if err := f.d.Handle.RecordACMETry(ctx, s.Authorizations[0], x); err != nil {
				t.Fatal(err)
			}
		}
	}
	v, _ := c.DNS01ChallengeRecord(ch.Token)
	d.TXT("_acme-challenge.a.internal", v)
	f.run()
	if z, err := c.WaitAuthorization(ctx, o.AuthzURLs[0]); err != nil || z.Status != client.StatusValid {
		t.Errorf("after the restart: %+v %v", z, err)
	}
}

func TestTiming(t *testing.T) {
	t.Parallel()
	if got, want := timingOf(acme.Default()), (timing{2 * time.Second, 15 * time.Second, 90 * time.Second}); got != want {
		t.Errorf("%+v, want %+v", got, want)
	}
}
