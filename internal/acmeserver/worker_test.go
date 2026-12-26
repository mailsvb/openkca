package acmeserver

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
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
	f.h.retry = func(int) time.Duration { return 100 * time.Millisecond }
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

// TestCheckRetried: a check that fails at first is repeated until its time
// is up.
func TestCheckRetried(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	f, d, _ := checked(t, func(c *acme.Config) { c.RetrySeconds = 4 })
	f.run()
	c := fast(f.registered())
	start := func(name string) (*client.Order, *client.Challenge) {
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
	late, ch := start("late.internal")
	never, _ := start("never.internal")
	time.Sleep(300 * time.Millisecond)
	v, _ := c.DNS01ChallengeRecord(ch.Token)
	d.TXT("_acme-challenge.late.internal", v)
	if z, err := c.WaitAuthorization(ctx, late.AuthzURLs[0]); err != nil || z.Status != client.StatusValid {
		t.Errorf("late record: %+v %v", z, err)
	}
	_, err := c.WaitAuthorization(ctx, never.AuthzURLs[0])
	var ae *client.AuthorizationError
	if !errors.As(err, &ae) || len(ae.Errors) != 1 || !strings.Contains(ae.Error(), "no TXT record") {
		t.Errorf("no record: %v", err)
	}
	if _, err := c.WaitOrder(ctx, never.URI); err == nil {
		t.Error("the order of a failed challenge is not invalid")
	}
	for _, o := range []*client.Order{late, never} {
		s := f.stored(o.URI)
		for _, ch := range s.Authorizations[0].Challenges {
			if ch.Type == "dns-01" && (len(ch.Tries) < 2 || len(ch.Tries[0].Steps) == 0) {
				t.Errorf("%s: tries %+v", s.Names[0].Value, ch.Tries)
			}
		}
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
			if err := f.d.Handle.RecordACMETry(ctx, s, s.Authorizations[0], x); err != nil {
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

func TestRetryDelay(t *testing.T) {
	t.Parallel()
	for n, want := range map[int]time.Duration{1: 2 * time.Second, 2: 4 * time.Second, 4: 16 * time.Second, 5: maxRetryDelay, 1000: maxRetryDelay} {
		if got := retryDelay(n); got != want {
			t.Errorf("after %d: %s, want %s", n, got, want)
		}
	}
}
