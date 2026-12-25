package acmeserver

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	client "golang.org/x/crypto/acme"

	"github.com/mailsvb/openkca/internal/acme"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/store"
)

// stored returns the stored order of an order URL.
func (f *fixture) stored(uri string) *db.ACMEOrder {
	f.t.Helper()
	o, err := f.d.Handle.DB.ACME().Order(context.Background(), f.c.ID, uri[strings.LastIndex(uri, "/")+1:])
	if err != nil || o == nil {
		f.t.Fatalf("order %s: %v", uri, err)
	}
	return o
}

// accepted starts an order and accepts it by hand.
func (f *fixture) accepted(c *client.Client, names ...client.AuthzID) *client.Order {
	f.t.Helper()
	ctx := context.Background()
	o, err := c.AuthorizeOrder(ctx, names)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.d.Handle.AcceptACMEOrder(ctx, f.c, f.stored(o.URI)); err != nil {
		f.t.Fatal(err)
	}
	return o
}

func csr(t *testing.T, key crypto.Signer, tpl x509.CertificateRequest) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &tpl, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestOrder(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t, nil)
	c := f.registered()
	o := f.accepted(c, append(client.DomainIDs("A.internal", "*.internal", "a.internal"), client.IPIDs("10.0.0.5")...)...)
	if len(o.Identifiers) != 3 || len(o.AuthzURLs) != 3 || o.Status != client.StatusPending {
		t.Fatalf("order: %+v", o)
	}
	z, err := c.GetAuthorization(ctx, o.AuthzURLs[1])
	if err != nil || !z.Wildcard || z.Identifier.Value != "internal" || z.Status != client.StatusValid || len(z.Challenges) != 1 {
		t.Errorf("wildcard authorization: %+v %v", z, err)
	}
	if z, err := c.GetAuthorization(ctx, o.AuthzURLs[2]); err != nil || z.Identifier.Type != "ip" || len(z.Challenges) != 2 {
		t.Errorf("IP authorization: %+v %v", z, err)
	}
	if o, err = c.WaitOrder(ctx, o.URI); err != nil || o.Status != client.StatusReady {
		t.Fatalf("accepted order: %+v %v", o, err)
	}

	key := ecKey(t)
	names := x509.CertificateRequest{DNSNames: []string{"a.internal", "*.internal"}, IPAddresses: []net.IP{net.ParseIP("10.0.0.5")}}
	der := csr(t, key, names)
	chain, certURL, err := c.CreateOrderCert(ctx, o.FinalizeURL, der, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(chain) != 2 {
		t.Fatalf("chain of %d, want the certificate and the issuing CA", len(chain))
	}
	leaf, _ := x509.ParseCertificate(chain[0])
	ca, _ := x509.ParseCertificate(chain[1])
	if err := leaf.CheckSignatureFrom(ca); err != nil {
		t.Error(err)
	}
	if !slices.Equal(leaf.DNSNames, []string{"a.internal", "*.internal"}) || len(leaf.IPAddresses) != 1 ||
		leaf.Subject.CommonName != "a.internal" || !slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) ||
		leaf.IsCA || leaf.NotAfter.Sub(leaf.NotBefore) != 90*24*time.Hour {
		t.Errorf("certificate: %v %v %v %v", leaf.Subject, leaf.DNSNames, leaf.IPAddresses, leaf.NotAfter)
	}
	if got, err := c.GetOrder(ctx, o.URI); err != nil || got.Status != client.StatusValid || got.CertURL != certURL {
		t.Errorf("finished order: %+v %v", got, err)
	}
	// The same request again gets the same certificate, another one none.
	if again, _, err := c.CreateOrderCert(ctx, o.FinalizeURL, der, true); err != nil || !bytes.Equal(again[0], chain[0]) {
		t.Errorf("finalized again: %v", err)
	}
	_, _, err = c.CreateOrderCert(ctx, o.FinalizeURL, csr(t, ecKey(t), names), true)
	wantProblem(t, err, "orderNotReady")

	// Other accounts see none of it.
	other := f.registered()
	for _, get := range []func() error{
		func() error { _, err := other.GetOrder(ctx, o.URI); return err },
		func() error { _, err := other.GetAuthorization(ctx, o.AuthzURLs[0]); return err },
		func() error { _, err := other.GetChallenge(ctx, z.Challenges[0].URI); return err },
		func() error { _, err := other.FetchCert(ctx, certURL, true); return err },
	} {
		if err := get(); err == nil {
			t.Error("another account reads the order")
		}
	}
}

func TestNewOrderRefused(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t, func(c *acme.Config) { c.SAN.Max = 3; c.MaxOrders = 1 })
	c := f.registered()
	for _, tt := range []struct {
		ids  []client.AuthzID
		opt  []client.OrderOption
		want string
	}{
		{client.DomainIDs("www.example.com"), nil, "rejectedIdentifier"},
		{client.DomainIDs("a.internal", "www.example.com", "www.example.org"), nil, "rejectedIdentifier"},
		{client.DomainIDs("a.*.internal"), nil, "rejectedIdentifier"},
		{client.DomainIDs("10.0.0.5"), nil, "malformed"},
		{client.IPIDs("8.8.8.8"), nil, "rejectedIdentifier"},
		{client.IPIDs("nas"), nil, "rejectedIdentifier"},
		{[]client.AuthzID{{Type: "email", Value: "a@b.internal"}}, nil, "unsupportedIdentifier"},
		{nil, nil, "malformed"},
		{client.DomainIDs("a.internal", "b.internal", "c.internal", "d.internal"), nil, "malformed"},
		{client.DomainIDs("a.internal"), []client.OrderOption{client.WithOrderNotAfter(time.Now().Add(time.Hour))}, "malformed"},
	} {
		_, err := c.AuthorizeOrder(ctx, tt.ids, tt.opt...)
		if err == nil {
			t.Errorf("%v accepted", tt.ids)
			continue
		}
		wantProblem(t, err, tt.want)
	}
	if _, err := c.AuthorizeOrder(ctx, client.DomainIDs("a.internal")); err != nil {
		t.Fatal(err)
	}
	c.RetryBackoff = func(int, *http.Request, *http.Response) time.Duration { return -1 }
	_, err := c.AuthorizeOrder(ctx, client.DomainIDs("b.internal"))
	wantProblem(t, err, "rateLimited")

	f.configure(func(c *acme.Config) { c.Challenges = []string{acme.HTTP01} })
	_, err = c.AuthorizeOrder(ctx, client.DomainIDs("*.internal"))
	wantProblem(t, err, "rejectedIdentifier")
}

func TestFinalizeRefused(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t, func(c *acme.Config) { c.Subject.Rules = c.Subject.Rules[:1] })
	c := f.registered()
	o, err := c.AuthorizeOrder(ctx, client.DomainIDs("a.internal", "b.internal"))
	if err != nil {
		t.Fatal(err)
	}
	key := ecKey(t)
	both := []string{"a.internal", "b.internal"}
	_, _, err = c.CreateOrderCert(ctx, o.FinalizeURL, csr(t, key, x509.CertificateRequest{DNSNames: both}), true)
	wantProblem(t, err, "orderNotReady")
	if err := f.d.Handle.AcceptACMEOrder(ctx, f.c, f.stored(o.URI)); err != nil {
		t.Fatal(err)
	}
	uri, _ := url.Parse("https://a.internal/")
	for name, der := range map[string][]byte{
		"a name missing":  csr(t, key, x509.CertificateRequest{DNSNames: both[:1]}),
		"a name too many": csr(t, key, x509.CertificateRequest{DNSNames: append(slices.Clone(both), "c.internal")}),
		"an IP address":   csr(t, key, x509.CertificateRequest{DNSNames: both, IPAddresses: []net.IP{net.ParseIP("10.0.0.1")}}),
		"another CN":      csr(t, key, x509.CertificateRequest{DNSNames: both, Subject: pkix.Name{CommonName: "c.internal"}}),
		"an e-mail":       csr(t, key, x509.CertificateRequest{DNSNames: both, EmailAddresses: []string{"a@a.internal"}}),
		"a URI":           csr(t, key, x509.CertificateRequest{DNSNames: both, URIs: []*url.URL{uri}}),
		"no names":        csr(t, key, x509.CertificateRequest{}),
		"the account key": csr(t, c.Key, x509.CertificateRequest{DNSNames: both}),
		"no CSR":          []byte("x"),
	} {
		_, _, err := c.CreateOrderCert(ctx, o.FinalizeURL, der, true)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		wantProblem(t, err, "badCSR")
	}
	// Nothing but the names comes from the CSR.
	der, _, err := c.CreateOrderCert(ctx, o.FinalizeURL, csr(t, key, x509.CertificateRequest{DNSNames: both[1:],
		Subject: pkix.Name{CommonName: "a.internal", Organization: []string{"Evil Corp"}}}), true)
	if err != nil {
		t.Fatal(err)
	}
	if leaf, _ := x509.ParseCertificate(der[0]); leaf.Subject.String() != "CN=a.internal" || !slices.Equal(leaf.DNSNames, both) {
		t.Errorf("certificate: %v %v", leaf.Subject, leaf.DNSNames)
	}
}

// TestFinalizeRace finalizes one order many times at once, each time with
// another key: there must be one certificate.
func TestFinalizeRace(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t, nil)
	c := f.registered()
	o := f.accepted(c, client.DomainIDs("a.internal")...)
	var wg sync.WaitGroup
	results := make(chan string, 8)
	for range cap(results) {
		body := csr(t, ecKey(t), x509.CertificateRequest{DNSNames: []string{"a.internal"}})
		payload, _ := json.Marshal(map[string]string{"csr": b64.EncodeToString(body)})
		head := map[string]any{"alg": "ES256", "kid": string(c.KID), "nonce": f.nonce(), "url": o.FinalizeURL}
		msg := sign(c.Key.(*ecdsa.PrivateKey), head, string(payload))
		wg.Go(func() { a := f.post(o.FinalizeURL, msg); results <- fmt.Sprint(a.status, a.typ) })
	}
	wg.Wait()
	close(results)
	got := map[string]int{}
	for r := range results {
		got[r]++
	}
	snap, _ := f.d.Handle.Snapshot(ctx)
	if n := len(store.IssuedBy(snap, f.c.ID)); got["200"] != 1 || got["403orderNotReady"] != cap(results)-1 || n != 1 {
		t.Errorf("answers %v, %d certificates", got, n)
	}
}

func TestRevoke(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t, nil)
	owner, other := f.registered(), f.registered()
	issue := func(c *client.Client) ([]byte, *ecdsa.PrivateKey) {
		t.Helper()
		o, key := f.accepted(c, client.DomainIDs("a.internal")...), ecKey(t)
		der, _, err := c.CreateOrderCert(ctx, o.FinalizeURL, csr(t, key, x509.CertificateRequest{DNSNames: []string{"a.internal"}}), false)
		if err != nil {
			t.Fatal(err)
		}
		return der[0], key
	}
	cert, _ := issue(owner)
	wantProblem(t, other.RevokeCert(ctx, nil, cert, client.CRLReasonUnspecified), "unauthorized")
	wantProblem(t, other.RevokeCert(ctx, ecKey(t), cert, client.CRLReasonUnspecified), "unauthorized")
	wantProblem(t, owner.RevokeCert(ctx, nil, cert, client.CRLReasonCACompromise), "badRevocationReason")
	if err := owner.RevokeCert(ctx, nil, cert, client.CRLReasonSuperseded); err != nil {
		t.Fatal(err)
	}
	// The client takes alreadyRevoked for success; the store has one entry.
	if err := owner.RevokeCert(ctx, nil, cert, client.CRLReasonUnspecified); err != nil {
		t.Errorf("revoked again: %v", err)
	}
	cert2, key := issue(owner)
	if err := other.RevokeCert(ctx, key, cert2, client.CRLReasonKeyCompromise); err != nil {
		t.Errorf("with the certificate's key: %v", err)
	}
	// An account that has proven the names may revoke, too.
	cert3, _ := issue(owner)
	f.accepted(other, client.DomainIDs("a.internal", "b.internal")...)
	if err := other.RevokeCert(ctx, nil, cert3, client.CRLReasonUnspecified); err != nil {
		t.Errorf("by an account that has proven the name: %v", err)
	}
	snap, _ := f.d.Handle.Snapshot(ctx)
	if len(snap.Revocations) != 3 {
		t.Errorf("revocations: %+v", snap.Revocations)
	}
	// Certificates the connector did not issue are none of its business.
	for _, c := range snap.Certs {
		if c.ID == f.root {
			wantProblem(t, owner.RevokeCert(ctx, nil, c.DER, client.CRLReasonUnspecified), "malformed")
		}
	}
	log, err := f.d.Handle.AuditLog(ctx, 0, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, e := range log {
		seen[e.Action]++
	}
	if seen["acme.issue"] != 3 || seen["acme.revoke"] != 3 || seen["acme.account_create"] != 2 {
		t.Errorf("audit log: %v", seen)
	}
}

// TestRootIssuer: a root that issues itself is part of the chain, which
// certbot requires.
func TestRootIssuer(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t, nil)
	f.c.CAID = f.root
	f.configure(nil)
	c := f.registered()
	o := f.accepted(c, client.DomainIDs("a.internal")...)
	chain, _, err := c.CreateOrderCert(ctx, o.FinalizeURL, csr(t, ecKey(t), x509.CertificateRequest{DNSNames: []string{"a.internal"}}), true)
	if err != nil || len(chain) != 2 {
		t.Errorf("chain of %d, %v", len(chain), err)
	}
}

func TestDeactivateAuthorization(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t, nil)
	c := f.registered()
	o, err := c.AuthorizeOrder(ctx, client.DomainIDs("a.internal"))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.RevokeAuthorization(ctx, o.AuthzURLs[0]); err != nil {
		t.Fatal(err)
	}
	if z, err := c.GetAuthorization(ctx, o.AuthzURLs[0]); err != nil || z.Status != client.StatusDeactivated {
		t.Errorf("authorization: %+v %v", z, err)
	}
	if got := f.stored(o.URI); got.Status != db.ACMEInvalid {
		t.Errorf("order: %s", got.Status)
	}
}
