package acmeserver

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/x509"
	"net/http"
	"strings"
	"testing"
	"time"

	client "golang.org/x/crypto/acme"

	"github.com/mailsvb/openkca/internal/acme"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/tmpl"
)

// bound registers a client with a new binding key.
func (f *fixture) bound(o db.EABOptions) (*ecClient, *db.ACMEEABKey, error) {
	f.t.Helper()
	k, secret, err := f.d.Handle.CreateEABKey(context.Background(), f.c, "key", o, f.d.Keyring())
	if err != nil {
		f.t.Fatal(err)
	}
	key := ecKey(f.t)
	a, err := f.client(key).Register(context.Background(), &client.Account{
		ExternalAccountBinding: &client.ExternalAccountBinding{KID: k.UUID, Key: secret}}, client.AcceptTOS)
	if err != nil {
		return nil, k, err
	}
	return &ecClient{f, key, a.URI}, k, nil
}

// TestBindingLimits: a binding key limits what its accounts may order, from
// the next order on.
func TestBindingLimits(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newFixture(t, func(c *acme.Config) { c.EAB = true })
	short := f.ca("Short CA", pki.KeySpec{Type: "EC", Curve: "P-384"})
	def := f.c.Profiles[0]
	f.setProfiles(def, db.ACMEProfile{Name: "short", CAID: short, Validity: tmpl.Validity{N: 7}},
		db.ACMEProfile{Name: "pq", CAID: short, Validity: tmpl.Validity{N: 9}})
	c, k, err := f.bound(db.EABOptions{MaxAccounts: 1, Names: []string{"*.lab.internal"}, Profiles: []string{"short"}})
	if err != nil {
		t.Fatal(err)
	}
	refused := func(what string, a answer, typ, text string) {
		t.Helper()
		if a.typ != typ || !strings.Contains(string(a.body), text) {
			t.Errorf("%s: %d %s", what, a.status, a.body)
		}
	}
	_, a := c.order(nil)
	refused("another name", a, "rejectedIdentifier", `binding key of the account does not allow \"a.internal\"`)
	a = c.post(f.url("new-authz"), map[string]any{"identifier": map[string]string{"type": "dns", "value": "a.internal"}})
	refused("another name in advance", a, "rejectedIdentifier", "binding key")

	change := func(o db.EABOptions) {
		t.Helper()
		if err := f.d.Handle.ChangeEABKey(ctx, f.c, k, "key", o); err != nil {
			t.Fatal(err)
		}
	}
	change(db.EABOptions{Names: []string{"a.internal"}, Profiles: []string{"short"}})
	o, a := c.order(nil)
	if a.status != http.StatusCreated || o.Profile == nil || *o.Profile != "short" {
		t.Fatalf("the only profile: %d %s", a.status, a.body)
	}
	x, a := c.finish(o)
	if x == nil {
		t.Fatalf("finish: %s", a.body)
	}
	if d := time.Until(x.NotAfter); d > 7*24*time.Hour || x.Issuer.CommonName != "Short CA" {
		t.Errorf("certificate of %s for %v", x.Issuer.CommonName, d)
	}
	// Not asked for, but not the default either: no reason to renew.
	if start, _, _ := f.renewal(x); start.Before(time.Now()) {
		t.Errorf("to be renewed at %v", start)
	}
	_, a = c.order("pq")
	refused("another profile", a, "invalidProfile", "but short")
	change(db.EABOptions{Profiles: []string{"short", "pq"}})
	_, a = c.order(nil)
	refused("without the default", a, "invalidProfile", "ask for one of short, pq")
	if o, a := c.order("pq"); o.Profile == nil || *o.Profile != "pq" {
		t.Errorf("one of two: %s", a.body)
	}
	change(db.EABOptions{Profiles: []string{"pq", "default"}})
	if o, a := c.order(nil); o.Profile == nil || *o.Profile != "default" {
		t.Errorf("with the default: %s", a.body)
	}
	change(db.EABOptions{Profiles: []string{"gone"}})
	_, a = c.order(nil)
	refused("a profile that is gone", a, "invalidProfile", `does not offer the profile \"gone\"`)
	f.setProfiles(def)
	_, a = c.order(nil)
	refused("a profile that is gone, with a single one", a, "invalidProfile", "does not allow the default profile")
	change(db.EABOptions{})
	if _, a := c.order(nil); a.status != http.StatusCreated {
		t.Errorf("without limits: %s", a.body)
	}
}

func TestBindingEnds(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newFixture(t, func(c *acme.Config) { c.EAB = true })
	_, _, err := f.bound(db.EABOptions{Expires: time.Now().Add(-time.Minute)})
	wantProblem(t, err, "unauthorized")
	if err == nil || !strings.Contains(err.Error(), "has expired") {
		t.Errorf("expired: %v", err)
	}
	c, k, err := f.bound(db.EABOptions{})
	if err != nil {
		t.Fatal(err)
	}
	o, _ := c.order(nil)
	if x, a := c.finish(o); x == nil {
		t.Fatalf("%s", a.body)
	}
	open, _ := c.order(nil)
	if n, certs, err := f.d.Handle.RevokeEABKey(ctx, f.c, k, true); err != nil || n != 1 || certs != 1 {
		t.Fatalf("revoke: %d %d %v", n, certs, err)
	}
	if a := c.post(open.uri, nil); a.typ != "unauthorized" || !strings.Contains(string(a.body), "binding key of the account was revoked") {
		t.Errorf("after that: %s", a.body)
	}
	if o := f.stored(open.uri); o.Status != db.ACMEInvalid {
		t.Errorf("the open order is %s", o.Status)
	}
	// Nobody else registers with it either.
	_, err = f.client(ecKey(t)).Register(ctx, &client.Account{ExternalAccountBinding: &client.ExternalAccountBinding{KID: k.UUID, Key: []byte("any")}}, client.AcceptTOS)
	if err == nil || !strings.Contains(err.Error(), "was revoked") {
		t.Errorf("registering: %v", err)
	}
}

// TestBlockedKeys: no certificate and no account for a blocked key, whoever
// found out that it is compromised.
func TestBlockedKeys(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newFixture(t, nil)
	c := newECClient(f)
	key := ecKey(t)
	request := func(key crypto.Signer) map[string]string {
		return map[string]string{"csr": b64.EncodeToString(csr(t, key.(*ecdsa.PrivateKey), x509.CertificateRequest{DNSNames: []string{"a.internal"}}))}
	}
	order := func() order {
		t.Helper()
		o, _ := c.order(nil)
		if err := f.d.Handle.AcceptACMEOrder(ctx, f.c, f.stored(o.uri)); err != nil {
			t.Fatal(err)
		}
		return o
	}
	o := order()
	if a := c.post(o.Finalize, request(key)); a.status != http.StatusOK {
		t.Fatalf("%s", a.body)
	}
	der := f.cert(f.stored(o.uri).CertID)
	// The holder of the key reports it.
	if err := f.client(nil).RevokeCert(ctx, key, der, client.CRLReasonKeyCompromise); err != nil {
		t.Fatal(err)
	}
	o = order()
	if a := c.post(o.Finalize, request(key)); a.typ != "badCSR" || !strings.Contains(string(a.body), "make a new key") {
		t.Errorf("with the same key: %s", a.body)
	}
	if a := c.post(o.Finalize, request(ecKey(t))); a.status != http.StatusOK {
		t.Errorf("the order goes on with another: %s", a.body)
	}
	_, err := f.client(key).Register(ctx, &client.Account{}, client.AcceptTOS)
	wantProblem(t, err, "badPublicKey")
	wantProblem(t, (&client.Client{Key: c.key, KID: client.KeyID(c.kid), HTTPClient: f.ts.Client(), DirectoryURL: f.url("directory")}).AccountKeyRollover(ctx, key), "badPublicKey")

	// An account whose own key is blocked.
	spki, err := x509.MarshalPKIXPublicKey(c.key.Public())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.d.Handle.DB.Write(ctx, func(tx *db.Tx) error { _, err := tx.BlockKey(ctx, spki, db.BlockedManual, ""); return err }); err != nil {
		t.Fatal(err)
	}
	if _, a := c.order(nil); a.typ != "badPublicKey" {
		t.Errorf("an account with a blocked key: %s", a.body)
	}
}

// cert is the DER of a certificate in the database.
func (f *fixture) cert(id int64) []byte {
	f.t.Helper()
	snap, err := f.d.Handle.Snapshot(context.Background())
	if err != nil {
		f.t.Fatal(err)
	}
	for _, c := range snap.Certs {
		if c.ID == id {
			return c.DER
		}
	}
	f.t.Fatal("no certificate")
	return nil
}
