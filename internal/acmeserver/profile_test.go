package acmeserver

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/acme"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/store"
	"github.com/mailsvb/openkca/internal/tmpl"
)

// ca issues a CA certificate signed by the root.
func (f *fixture) ca(name string, spec pki.KeySpec) int64 {
	f.t.Helper()
	id, err := f.d.Handle.Issue(context.Background(), store.IssueParams{Name: "internal " + name, Subject: []pki.DNAttr{{Name: "CN", Value: name}},
		NewKey: &spec, NotBefore: time.Now().Add(-2 * time.Hour), SignerID: f.root, NotAfter: time.Now().AddDate(1, 0, 0), Hash: "sha256",
		Ext: pki.ExtSpec{CA: 1, BCCritical: true, SubKey: true, AuthKey: true, KeyUse: 1<<5 | 1<<6, KUCritical: true}}, f.d.Keyring())
	if err != nil {
		f.t.Fatal(err)
	}
	return id
}

// setProfiles saves the connector with other profiles.
func (f *fixture) setProfiles(l ...db.ACMEProfile) {
	f.t.Helper()
	f.c.Profiles = l
	if err := f.d.Handle.SaveConnector(context.Background(), f.c, ""); err != nil {
		f.t.Fatal(err)
	}
}

// ecClient makes the requests the client library has no function for.
type ecClient struct {
	f   *fixture
	key *ecdsa.PrivateKey
	kid string
}

func newECClient(f *fixture) *ecClient {
	f.t.Helper()
	key := f.registered().Key.(*ecdsa.PrivateKey)
	k, err := acme.ParseJWK([]byte(jwk(key)))
	if err != nil {
		f.t.Fatal(err)
	}
	a, err := f.d.Handle.DB.ACME().AccountByKey(context.Background(), f.c.ID, k.Thumbprint)
	if err != nil || a == nil {
		f.t.Fatal(a, err)
	}
	return &ecClient{f, key, f.url("acct/" + a.UUID)}
}

func (c *ecClient) post(url string, payload any) answer {
	c.f.t.Helper()
	b := []byte{}
	if payload != nil {
		b, _ = json.Marshal(payload)
	}
	return c.f.post(url, sign(c.key, map[string]any{"alg": "ES256", "kid": c.kid, "nonce": c.f.nonce(), "url": url}, string(b)))
}

type order struct {
	uri                           string
	Status, Finalize, Certificate string
	Profile                       *string
}

// order starts an order for a.internal; profile nil asks for none.
func (c *ecClient) order(profile any) (order, answer) {
	c.f.t.Helper()
	m := map[string]any{"identifiers": []any{map[string]string{"type": "dns", "value": "a.internal"}}}
	if profile != nil {
		m["profile"] = profile
	}
	a := c.post(c.f.url("new-order"), m)
	o := order{uri: a.header.Get("Location")}
	json.Unmarshal(a.body, &o)
	return o, a
}

// finish accepts the order by hand and gets the certificate.
func (c *ecClient) finish(o order) (*x509.Certificate, answer) {
	f := c.f
	f.t.Helper()
	if err := f.d.Handle.AcceptACMEOrder(context.Background(), f.c, f.stored(o.uri)); err != nil {
		f.t.Fatal(err)
	}
	a := c.post(o.Finalize, map[string]string{"csr": b64.EncodeToString(csr(f.t, ecKey(f.t), x509.CertificateRequest{DNSNames: []string{"a.internal"}}))})
	if a.status != http.StatusOK {
		return nil, a
	}
	json.Unmarshal(a.body, &o)
	p, _ := pem.Decode(c.post(o.Certificate, nil).body)
	x, err := pki.ParseCertificate(p.Bytes)
	if err != nil {
		f.t.Fatal(err)
	}
	return x, a
}

func (f *fixture) directory() (profiles map[string]string, meta map[string]any) {
	f.t.Helper()
	r, err := f.ts.Client().Get(f.url("directory"))
	if err != nil {
		f.t.Fatal(err)
	}
	defer r.Body.Close()
	var d struct{ Meta map[string]any }
	if err := json.NewDecoder(r.Body).Decode(&d); err != nil || r.StatusCode != http.StatusOK {
		f.t.Fatalf("directory: %d %v", r.StatusCode, err)
	}
	l, ok := d.Meta["profiles"].(map[string]any)
	if !ok {
		return nil, d.Meta
	}
	profiles = map[string]string{}
	for n, v := range l {
		s, err := url.PathUnescape(strings.TrimPrefix(v.(string), "data:text/plain;charset=utf-8,"))
		if err != nil || !strings.HasPrefix(v.(string), "data:text/plain;charset=utf-8,") || strings.ContainsAny(v.(string), " \"\n") {
			f.t.Errorf("description of %s: %q", n, v)
		}
		profiles[n] = s
	}
	return profiles, d.Meta
}

// TestSingleProfile: one profile, whatever its name, is not mentioned.
func TestSingleProfile(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	if _, meta := f.directory(); meta["profiles"] != nil {
		t.Errorf("the directory has profiles: %v", meta)
	}
	c := newECClient(f)
	for _, profile := range []any{nil, "", "default", "pq"} {
		o, a := c.order(profile)
		if a.status != http.StatusCreated || o.Profile != nil {
			t.Fatalf("order with profile %v: %d %s", profile, a.status, a.body)
		}
		if x, a := c.finish(o); x == nil || x.Issuer.CommonName != "Issuing CA" {
			t.Errorf("certificate with profile %v: %d %s", profile, a.status, a.body)
		}
	}
}

func TestProfiles(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	classic := f.c.Profiles[0]
	pq := db.ACMEProfile{Name: "pq", CAID: f.ca("Zuhause PQ, Köln", pki.KeySpec{Type: "ML-DSA", Param: "ML-DSA-65"}), Validity: tmpl.Validity{N: 160, Unit: tmpl.Hours}}
	day := db.ACMEProfile{Name: "one-day", CAID: classic.CAID, Validity: tmpl.Validity{N: 1}}
	f.setProfiles(day, classic, pq)

	got, _ := f.directory()
	want := map[string]string{"one-day": "Valid for 1 day, issued by Issuing CA", "default": "Valid for 90 days, issued by Issuing CA",
		"pq": "Valid for 160 hours, issued by Zuhause PQ, Köln"}
	for n, s := range want {
		if got[n] != s {
			t.Errorf("profile %s: %q, want %q", n, got[n], s)
		}
	}
	if len(got) != len(want) {
		t.Errorf("profiles: %v", got)
	}

	c := newECClient(f)
	for _, tt := range []struct {
		ask      any
		profile  string
		issuer   string
		lifetime time.Duration
	}{
		{nil, "default", "Issuing CA", 90 * 24 * time.Hour}, // the default need not be the first
		{"", "default", "Issuing CA", 90 * 24 * time.Hour},
		{"one-day", "one-day", "Issuing CA", 24 * time.Hour},
		{"pq", "pq", "Zuhause PQ, Köln", 160 * time.Hour},
	} {
		o, a := c.order(tt.ask)
		if a.status != http.StatusCreated || o.Profile == nil || *o.Profile != tt.profile {
			t.Fatalf("order with profile %v: %d %s", tt.ask, a.status, a.body)
		}
		x, a := c.finish(o)
		if x == nil || x.Issuer.CommonName != tt.issuer || x.NotAfter.Sub(x.NotBefore) != tt.lifetime {
			t.Errorf("certificate with profile %v: %d %s %+v", tt.ask, a.status, a.body, x)
		}
	}
	for _, name := range []any{"PQ", "tlsserver"} {
		if _, a := c.order(name); a.typ != "invalidProfile" || a.status != http.StatusBadRequest {
			t.Errorf("order with profile %v: %d %s", name, a.status, a.body)
		}
	}

	log, err := f.d.Handle.AuditLog(t.Context(), 0, 0, 20)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range log {
		found = found || e.Action == "acme.issue" && strings.Contains(e.Detail, "profile pq,")
	}
	if !found {
		t.Error("the audit log does not name the profile")
	}
}

// TestProfileChanged: open orders keep what they were promised.
func TestProfileChanged(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	first := f.c.Profiles[0]
	other := db.ACMEProfile{Name: "other", CAID: f.ca("Other CA", pki.KeySpec{Type: "EC", Curve: "P-384"}), Validity: tmpl.Validity{N: 7}}
	f.setProfiles(first, other)
	c := newECClient(f)
	byDefault, _ := c.order(nil)
	byName, a := c.order("other")
	if a.status != http.StatusCreated {
		t.Fatalf("%d %s", a.status, a.body)
	}
	// Another CA and lifetime for the default, and the other one is gone.
	f.setProfiles(db.ACMEProfile{Name: "default", Default: true, CAID: other.CAID, Validity: tmpl.Validity{N: 1}})
	if x, a := c.finish(byDefault); x == nil || x.Issuer.CommonName != "Issuing CA" || x.NotAfter.Sub(x.NotBefore) != 90*24*time.Hour {
		t.Errorf("order of a changed profile: %d %s", a.status, a.body)
	}
	if x, a := c.finish(byName); x == nil || x.Issuer.CommonName != "Other CA" || x.NotAfter.Sub(x.NotBefore) != 7*24*time.Hour {
		t.Errorf("order of a removed profile: %d %s", a.status, a.body)
	}
	o, _ := c.order(nil)
	if x, a := c.finish(o); x == nil || x.Issuer.CommonName != "Other CA" || x.NotAfter.Sub(x.NotBefore) != 24*time.Hour {
		t.Errorf("new order: %d %s", a.status, a.body)
	}
}

// TestProfileCAUnusable: a profile whose CA cannot sign is not offered, and
// no other takes its place.
func TestProfileCAUnusable(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	first := f.c.Profiles[0]
	other := db.ACMEProfile{Name: "other", CAID: f.ca("Other CA", pki.KeySpec{Type: "EC", Curve: "P-384"}), Validity: tmpl.Validity{N: 7}}
	f.setProfiles(first, other)
	c := newECClient(f)
	open, _ := c.order("other")
	trash := func(id int64) {
		t.Helper()
		if err := f.d.Handle.Delete(t.Context(), id); err != nil {
			t.Fatal(err)
		}
	}
	trash(other.CAID)
	if got, _ := f.directory(); len(got) != 1 || got["default"] == "" {
		t.Errorf("profiles: %v", got)
	}
	if _, a := c.order("other"); a.typ != "invalidProfile" {
		t.Errorf("order: %d %s", a.status, a.body)
	}
	if _, a := c.finish(open); a.typ != "invalidProfile" {
		t.Errorf("open order: %d %s", a.status, a.body)
	}
	if o, a := c.order(nil); a.status != http.StatusCreated || *o.Profile != "default" {
		t.Errorf("default: %d %s", a.status, a.body)
	}

	// Now the default's CA is the one that is gone.
	if err := f.d.Handle.Restore(t.Context(), other.CAID); err != nil {
		t.Fatal(err)
	}
	trash(first.CAID)
	if _, a := c.order(nil); a.status != http.StatusServiceUnavailable {
		t.Errorf("without a default: %d %s", a.status, a.body)
	}
	if o, a := c.order("other"); a.status != http.StatusCreated {
		t.Errorf("restored: %d %s", a.status, a.body)
	} else if x, _ := c.finish(o); x == nil || x.Issuer.CommonName != "Other CA" {
		t.Errorf("certificate of the restored CA: %+v", x)
	}
	// Neither does a revoked CA sign.
	open, _ = c.order("other")
	if err := f.d.Handle.Revoke(t.Context(), other.CAID, store.Revocation{Reason: 2}); err != nil {
		t.Fatal(err)
	}
	if _, a := c.finish(open); a.status != http.StatusServiceUnavailable {
		t.Errorf("order of a revoked CA: %d %s", a.status, a.body)
	}
	if err := f.d.Handle.Unrevoke(t.Context(), other.CAID); err != nil {
		t.Fatal(err)
	}
	// Without any CA the connector is not available.
	trash(other.CAID)
	r, err := f.ts.Client().Get(f.url("directory"))
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("without a CA: %d", r.StatusCode)
	}
}
