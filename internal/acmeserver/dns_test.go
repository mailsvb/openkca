package acmeserver

import (
	"crypto/x509"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	client "golang.org/x/crypto/acme"

	"github.com/mailsvb/openkca/internal/acme"
	"github.com/mailsvb/openkca/internal/db"
)

func persistOn(c *acme.Config) {
	c.Names = []string{"ca.internal", "old-ca.internal"}
	c.Challenges = append(c.Challenges, acme.DNSPersist01)
}

// record is a dns-persist-01 record for the client's account.
func (c *ecClient) record(name string, wildcard bool, until time.Time) (at, value string) {
	c.f.t.Helper()
	k, err := acme.ParseJWK([]byte(jwk(c.key)))
	if err != nil {
		c.f.t.Fatal(err)
	}
	at, value, err = acme.Persist{Name: db.ACMEName{Type: "dns", Value: name}, Wildcard: wildcard, AccountURL: c.kid, Thumbprint: k.Thumbprint,
		Issuers: []string{"ca.internal"}}.Record(until)
	if err != nil {
		c.f.t.Fatal(err)
	}
	return at, value
}

type authz struct {
	uri        string
	Status     string
	Expires    time.Time
	Wildcard   bool
	Challenges []struct {
		Type, URL, Status string
		Token             *string
		IssuerDomainNames []string
		Error             *struct{ Type, Detail string }
	}
}

func (z authz) persist(t *testing.T) int {
	t.Helper()
	for i, c := range z.Challenges {
		if c.Type == acme.DNSPersist01 {
			return i
		}
	}
	t.Fatalf("no dns-persist-01 in %+v", z)
	return 0
}

type fullOrder struct {
	uri            string
	Status         string
	Expires        time.Time
	Finalize       string
	Authorizations []string
	Error          any
}

func (c *ecClient) newOrder(names ...string) fullOrder {
	c.f.t.Helper()
	var ids []map[string]string
	for _, n := range names {
		typ := "dns"
		if strings.HasPrefix(n, "10.") {
			typ = "ip"
		}
		ids = append(ids, map[string]string{"type": typ, "value": n})
	}
	a := c.post(c.f.url("new-order"), map[string]any{"identifiers": ids})
	o := fullOrder{uri: a.header.Get("Location")}
	if a.status != http.StatusCreated || json.Unmarshal(a.body, &o) != nil {
		c.f.t.Fatalf("order: %d %s", a.status, a.body)
	}
	return o
}

func (c *ecClient) authz(url string) authz {
	c.f.t.Helper()
	a := c.post(url, nil)
	z := authz{uri: url}
	if a.status != http.StatusOK || json.Unmarshal(a.body, &z) != nil {
		c.f.t.Fatalf("authorization: %d %s", a.status, a.body)
	}
	return z
}

func (c *ecClient) finalize(o fullOrder, names ...string) answer {
	c.f.t.Helper()
	return c.post(o.Finalize, map[string]string{"csr": b64.EncodeToString(csr(c.f.t, ecKey(c.f.t), x509.CertificateRequest{DNSNames: names}))})
}

func TestDirectoryNames(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	meta := func() (caa, persist []string) {
		t.Helper()
		r, err := f.ts.Client().Get(f.url("directory"))
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		var v struct {
			Meta struct{ CaaIdentities, IssuerDomainNames []string }
		}
		if err := json.NewDecoder(r.Body).Decode(&v); err != nil {
			t.Fatal(err)
		}
		return v.Meta.CaaIdentities, v.Meta.IssuerDomainNames
	}
	if a, b := meta(); a != nil || b != nil {
		t.Errorf("without names: %v %v", a, b)
	}
	f.configure(func(c *acme.Config) { c.Names = []string{"ca.internal"} })
	if a, b := meta(); !slices.Equal(a, []string{"ca.internal"}) || b != nil {
		t.Errorf("with a name: %v %v", a, b)
	}
	f.configure(persistOn)
	if a, b := meta(); len(a) != 2 || !slices.Equal(a, b) {
		t.Errorf("with dns-persist-01: %v %v", a, b)
	}
}

// TestPersistAtOnce: with the record in place, an order needs no challenge.
func TestPersistAtOnce(t *testing.T) {
	t.Parallel()
	f, d, _ := checked(t, persistOn)
	c, stranger := newECClient(f), newECClient(f)
	d.TXT(c.record("a.internal", false, time.Time{}))
	d.TXT(c.record("wild.internal", true, time.Time{}))

	o := c.newOrder("a.internal")
	if o.Status != db.ACMEReady {
		t.Fatalf("the order is %s", o.Status)
	}
	z := c.authz(o.Authorizations[0])
	if len(z.Challenges) != 1 || z.Status != db.ACMEValid || z.Challenges[0].Type != acme.DNSPersist01 || z.Challenges[0].Status != db.ACMEValid ||
		z.Challenges[0].Token != nil || !slices.Equal(z.Challenges[0].IssuerDomainNames, []string{"ca.internal", "old-ca.internal"}) {
		t.Errorf("authorization %+v", z)
	}
	if a := c.finalize(o, "a.internal"); a.status != http.StatusOK {
		t.Errorf("finalize: %d %s", a.status, a.body)
	}
	if s := f.stored(o.uri); s.Authorizations[0].Method != acme.DNSPersist01 || s.Authorizations[0].Validated.IsZero() || s.Error != nil {
		t.Errorf("stored %+v", s.Authorizations[0])
	}

	// Not for another account, name or a wildcard; the usual way stays.
	for what, tt := range map[string]struct {
		c     *ecClient
		names []string
		want  string
	}{
		"another account":      {stranger, []string{"a.internal"}, db.ACMEPending},
		"another name":         {c, []string{"b.internal"}, db.ACMEPending},
		"below, by itself":     {c, []string{"x.wild.internal"}, db.ACMEPending},
		"wildcard not allowed": {c, []string{"*.a.internal"}, db.ACMEPending},
		"wildcard":             {c, []string{"*.wild.internal", "wild.internal"}, db.ACMEReady},
		"one of two":           {c, []string{"a.internal", "b.internal"}, db.ACMEPending},
		"an address":           {c, []string{"10.0.0.7"}, db.ACMEPending},
	} {
		if o := tt.c.newOrder(tt.names...); o.Status != tt.want {
			t.Errorf("%s: the order is %s, want %s", what, o.Status, tt.want)
		} else if tt.want == db.ACMEPending {
			z := tt.c.authz(o.Authorizations[len(o.Authorizations)-1])
			if ch := z.Challenges[z.persist(t)]; ch.Status != db.ACMEPending || ch.Error != nil || len(z.Challenges) < 2 {
				t.Errorf("%s: %+v", what, z)
			}
		}
	}

	// In advance.
	a := c.post(f.url("new-authz"), map[string]any{"identifier": map[string]string{"type": "dns", "value": "a.internal"}})
	if a.status != http.StatusCreated || !strings.Contains(string(a.body), `"status":"valid"`) {
		t.Errorf("in advance: %d %s", a.status, a.body)
	}
	// Without the record new names are not proven, and the setting counts.
	d.Remove("_validation-persist.wild.internal")
	if o := c.newOrder("wild.internal"); o.Status != db.ACMEPending {
		t.Errorf("the record is gone, the order is %s", o.Status)
	}
	d.TXT(c.record("c.internal", false, time.Time{}))
	f.configure(func(cfg *acme.Config) { cfg.DNS, cfg.SystemDNS = []string{d.Addr}, false })
	if o := c.newOrder("c.internal"); o.Status != db.ACMEPending {
		t.Errorf("switched off, the order is %s", o.Status)
	}
}

// TestPersistUntil: an order does not outlive the record that proves it.
func TestPersistUntil(t *testing.T) {
	t.Parallel()
	f, d, _ := checked(t, persistOn)
	c := newECClient(f)
	end := time.Now().Add(time.Hour).Truncate(time.Second)
	d.TXT(c.record("a.internal", false, end))
	d.TXT(c.record("soon.internal", false, time.Now().Add(time.Minute)))
	d.TXT(c.record("over.internal", false, time.Now().Add(-time.Minute)))
	if o := c.newOrder("a.internal"); o.Status != db.ACMEReady || !o.Expires.Equal(end) {
		t.Errorf("order %+v, want its end at %v", o, end)
	}
	for _, n := range []string{"soon.internal", "over.internal"} {
		if o := c.newOrder(n); o.Status != db.ACMEPending || time.Until(o.Expires) < 20*time.Hour {
			t.Errorf("%s: %+v", n, o)
		}
	}
	// Asked for, the record that ends soon is good enough.
	f.run()
	o := c.newOrder("soon.internal")
	z := c.authz(o.Authorizations[0])
	c.post(z.Challenges[z.persist(t)].URL, map[string]any{})
	until(t, "the order is ready", func() bool { return f.stored(o.uri).Status == db.ACMEReady })
	if s := f.stored(o.uri); time.Until(s.Expires) > time.Minute {
		t.Errorf("the order ends %v", s.Expires)
	}
}

// TestPersistAsked: clients that know the challenge can choose the record
// of a domain above the name.
func TestPersistAsked(t *testing.T) {
	t.Parallel()
	f, d, _ := checked(t, persistOn)
	f.run()
	c := newECClient(f)
	d.TXT(c.record("lab.internal", true, time.Time{}))
	o := c.newOrder("x.y.lab.internal")
	z := c.authz(o.Authorizations[0])
	ch := z.Challenges[z.persist(t)]
	for name, tt := range map[string]struct {
		payload any
		typ     string
	}{
		"itself":       {map[string]string{"ancestorDomain": "x.y.lab.internal"}, "malformed"},
		"not above":    {map[string]string{"ancestorDomain": "ab.internal"}, "malformed"},
		"empty":        {map[string]string{"ancestorDomain": ""}, "malformed"},
		"not a string": {map[string]int{"ancestorDomain": 1}, "malformed"},
	} {
		if a := c.post(ch.URL, tt.payload); a.typ != tt.typ {
			t.Errorf("%s: %d %s", name, a.status, a.body)
		}
	}
	if z := c.authz(z.uri); z.Challenges[z.persist(t)].Status != db.ACMEPending {
		t.Error("a refused answer started the check")
	}
	for _, other := range z.Challenges {
		if other.Type == acme.DNS01 {
			if a := c.post(other.URL, map[string]string{"ancestorDomain": "lab.internal"}); a.typ != "malformed" {
				t.Errorf("dns-01 with an ancestor: %d %s", a.status, a.body)
			}
		}
	}
	if a := c.post(ch.URL, map[string]string{"ancestorDomain": "lab.internal"}); a.status != http.StatusOK || strings.Contains(string(a.body), "ancestor") {
		t.Fatalf("answer: %d %s", a.status, a.body)
	}
	until(t, "the order is ready", func() bool { return f.stored(o.uri).Status == db.ACMEReady })
	// Asking again changes nothing.
	if a := c.post(ch.URL, map[string]any{}); a.status != http.StatusOK || !strings.Contains(string(a.body), `"valid"`) {
		t.Errorf("again: %d %s", a.status, a.body)
	}

	// The first answer stays; a wrong record is reported and tried again.
	o = c.newOrder("z.lab.internal")
	z = c.authz(o.Authorizations[0])
	ch = z.Challenges[z.persist(t)]
	c.post(ch.URL, map[string]any{})
	if a := c.post(ch.URL, map[string]string{"ancestorDomain": "lab.internal"}); a.typ != "malformed" {
		t.Errorf("another choice: %d %s", a.status, a.body)
	}
	until(t, "the failure is reported", func() bool {
		z := c.authz(z.uri)
		e := z.Challenges[z.persist(t)].Error
		return e != nil && strings.HasSuffix(e.Type, ":incorrectResponse")
	})
	d.TXT(c.record("z.lab.internal", false, time.Time{}))
	until(t, "the order is ready", func() bool { return f.stored(o.uri).Status == db.ACMEReady })
}

// TestPersistKeyChange: a record is bound to the account's key.
func TestPersistKeyChange(t *testing.T) {
	t.Parallel()
	f, d, _ := checked(t, persistOn)
	c := newECClient(f)
	d.TXT(c.record("a.internal", false, time.Time{}))
	key := ecKey(t)
	cl := &client.Client{Key: c.key, HTTPClient: f.ts.Client(), DirectoryURL: f.url("directory")}
	if err := cl.AccountKeyRollover(t.Context(), key); err != nil {
		t.Fatal(err)
	}
	c.key = key
	if o := c.newOrder("a.internal"); o.Status != db.ACMEPending {
		t.Errorf("the old key's record is taken: %s", o.Status)
	}
	d.TXT(c.record("a.internal", false, time.Time{}))
	if o := c.newOrder("a.internal"); o.Status != db.ACMEReady {
		t.Errorf("the new key's record is not taken: %s", o.Status)
	}
}

func TestCAA(t *testing.T) {
	t.Parallel()
	f, d, _ := checked(t, func(c *acme.Config) { persistOn(c); c.CAA = true })
	c := newECClient(f)
	accepted := func(names ...string) fullOrder {
		t.Helper()
		o := c.newOrder(names...)
		if o.Status == db.ACMEPending {
			if err := f.d.Handle.AcceptACMEOrder(t.Context(), f.c, f.stored(o.uri)); err != nil {
				t.Fatal(err)
			}
		}
		return o
	}
	issue := func(what, typ string, o fullOrder, names ...string) {
		t.Helper()
		a := c.finalize(o, names...)
		if a.typ != typ || (typ == "") != (a.status == http.StatusOK) {
			t.Errorf("%s: %d %s, want %q", what, a.status, a.body, typ)
		}
		s := f.stored(o.uri)
		if s.CAA == nil || (s.CAA.Result == "ok") != (typ == "") || len(s.CAA.Steps) != len(names) {
			t.Errorf("%s: recorded %+v", what, s.CAA)
		}
		if typ != "" && (s.Status != db.ACMEReady || s.CertID != 0) {
			t.Errorf("%s: the order is %s", what, s.Status)
		}
	}
	issue("no records", "", accepted("a.internal", "b.internal"), "a.internal", "b.internal")
	d.CAA("other.internal", 0, "issue", "letsencrypt.org")
	o := accepted("a.other.internal", "a.internal")
	issue("another CA's, accepted by hand", "caa", o, "a.other.internal", "a.internal")
	d.CAA("other.internal", 0, "issue", "ca.internal")
	issue("corrected", "", o, "a.other.internal", "a.internal")

	d.CAA("mine.internal", 0, "issue", "ca.internal; validationmethods=dns-persist-01; accounturi="+c.kid)
	issue("accepted by hand", "caa", accepted("mine.internal"), "mine.internal")
	d.TXT(c.record("mine.internal", false, time.Time{}))
	issue("by that method and account", "", accepted("mine.internal"), "mine.internal")
	d.CAA("wild.internal", 0, "issue", "ca.internal")
	d.CAA("wild.internal", 0, "issuewild", ";")
	issue("no wildcards", "caa", accepted("*.wild.internal"), "*.wild.internal")
	d.Fail("down.internal")
	issue("no answer", "dns", accepted("down.internal"), "down.internal")

	f.configure(func(c *acme.Config) { c.DNS, c.SystemDNS = []string{d.Addr}, false })
	o = accepted("x.other.internal")
	d.Remove("other.internal")
	d.CAA("other.internal", 0, "issue", "letsencrypt.org")
	if a := c.finalize(o, "x.other.internal"); a.status != http.StatusOK || f.stored(o.uri).CAA != nil {
		t.Errorf("switched off: %d %s", a.status, a.body)
	}
}
