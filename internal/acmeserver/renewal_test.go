package acmeserver

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/acme"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/store"
	"github.com/mailsvb/openkca/internal/tmpl"
)

// issued gets a certificate with a profile, nil for none.
func (c *ecClient) issued(profile any) (*x509.Certificate, order) {
	c.f.t.Helper()
	o, a := c.order(profile)
	if a.status != http.StatusCreated {
		c.f.t.Fatalf("order: %d %s", a.status, a.body)
	}
	x, a := c.finish(o)
	if x == nil {
		c.f.t.Fatalf("finalize: %d %s", a.status, a.body)
	}
	return x, o
}

// renewal asks for the renewal information of a certificate.
func (f *fixture) renewal(x *x509.Certificate) (start, end time.Time, poll time.Duration) {
	f.t.Helper()
	r, err := f.ts.Client().Get(f.url("renewal-info/" + acme.CertID(x.Raw)))
	if err != nil {
		f.t.Fatal(err)
	}
	defer r.Body.Close()
	var v struct {
		SuggestedWindow struct{ Start, End time.Time }
	}
	if err := json.NewDecoder(r.Body).Decode(&v); err != nil || r.StatusCode != http.StatusOK {
		f.t.Fatalf("renewal information: %d %v", r.StatusCode, err)
	}
	s, err := strconv.Atoi(r.Header.Get("Retry-After"))
	if err != nil || !v.SuggestedWindow.End.After(v.SuggestedWindow.Start) {
		f.t.Errorf("renewal information: %+v, Retry-After %q", v, r.Header.Get("Retry-After"))
	}
	return v.SuggestedWindow.Start, v.SuggestedWindow.End, time.Duration(s) * time.Second
}

// early tells whether a certificate should be renewed within the next day,
// and checks the reason.
func (f *fixture) early(x *x509.Certificate, o order, reason string) bool {
	f.t.Helper()
	start, end, _ := f.renewal(x)
	snap, err := f.d.Handle.Snapshot(f.t.Context())
	if err != nil {
		f.t.Fatal(err)
	}
	crt, err := acme.FindCert(snap, f.c.ID, acme.CertID(x.Raw))
	if err != nil || crt == nil {
		f.t.Fatal(crt, err)
	}
	if r := acme.RenewalOf(snap, snap.Connector(f.c.ID), crt, f.stored(o.uri), time.Now()); r.Reason != reason {
		f.t.Errorf("reason %q, want %q", r.Reason, reason)
	}
	return time.Until(start) < time.Minute && time.Until(end) <= 24*time.Hour
}

func near(a, b time.Time) bool { return a.Sub(b).Abs() < time.Minute }

func TestCertID(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	x, _ := newECClient(f).issued(nil)
	id := acme.CertID(x.Raw)
	get := func(id string) int {
		t.Helper()
		r, err := f.ts.Client().Get(f.url("renewal-info/" + id))
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r.StatusCode
	}
	for id, want := range map[string]int{
		id:                                    http.StatusOK,
		id + "=":                              http.StatusBadRequest,
		id + ".AA":                            http.StatusBadRequest,
		"AAAA":                                http.StatusBadRequest,
		".AAAA":                               http.StatusBadRequest,
		"AAAA.":                               http.StatusBadRequest,
		"AAAA.!":                              http.StatusBadRequest,
		"":                                    http.StatusNotFound,
		"AAAA" + id:                           http.StatusNotFound, // another key identifier
		id[:len(id)-4] + "AAAA":               http.StatusNotFound,
		"aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE": http.StatusNotFound, // the RFC's
	} {
		if got := get(id); got != want {
			t.Errorf("%q: %d, want %d", id, got, want)
		}
	}
	// Those the connector did not issue are not its business.
	snap, err := f.d.Handle.Snapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range snap.Certs {
		if c.ConnectorID == 0 && get(acme.CertID(c.DER)) != http.StatusNotFound {
			t.Errorf("answered for %s", c.Name)
		}
	}
	if r, err := f.ts.Client().Post(f.url("renewal-info/"+id), "application/json", nil); err != nil || r.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST: %v %v", r, err)
	}
}

// TestRenewalTime: without a reason, clients renew at the profile's time.
func TestRenewalTime(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(c *acme.Config) { c.Backdate = 1440 })
	first := f.c.Profiles[0]
	profile := func(name string, n int, unit, percent int) db.ACMEProfile {
		return db.ACMEProfile{Name: name, CAID: first.CAID, Validity: tmpl.Validity{N: n, Unit: unit}, RenewPercent: percent}
	}
	f.setProfiles(first, profile("half", 90, tmpl.Days, 50), profile("six", 160, tmpl.Hours, 0), profile("hour", 1, tmpl.Hours, 0))
	c := newECClient(f)
	for _, tt := range []struct {
		profile string
		share   float64
		width   time.Duration
		poll    time.Duration
	}{
		{"default", 2. / 3, 43 * time.Hour, 6 * time.Hour},
		{"half", .5, 43 * time.Hour, 6 * time.Hour},
		{"six", .5, 160 * time.Hour / 50, 6 * time.Hour},
		{"hour", .5, 72 * time.Second, 150 * time.Second},
	} {
		x, o := c.issued(tt.profile)
		start, end, poll := f.renewal(x)
		// The lifetime the client gets: the backdated part has passed.
		left := time.Until(x.NotAfter)
		if width := end.Sub(start); !near(start, time.Now().Add(time.Duration(float64(left)*tt.share))) ||
			width > left/49 && width > 2*time.Minute || width < min(tt.width, left)/2 {
			t.Errorf("%s: %v to %v of %v", tt.profile, time.Until(start), time.Until(end), left)
		}
		if poll > 6*time.Hour || poll < time.Minute || !end.Before(x.NotAfter) {
			t.Errorf("%s: asks again after %v, ends %v", tt.profile, poll, end)
		}
		if tt.profile != "hour" && poll > tt.poll {
			t.Errorf("%s: asks again after %v", tt.profile, poll)
		}
		if f.early(x, o, "") && tt.profile != "hour" {
			t.Errorf("%s: early", tt.profile)
		}
	}
	// The setting applies to certificates that are there already.
	x, _ := c.issued(nil)
	first.RenewPercent = 30
	f.setProfiles(first)
	if start, _, _ := f.renewal(x); !near(start, time.Now().Add(time.Until(x.NotAfter)*3/10)) {
		t.Errorf("after 30%%: %v", time.Until(start))
	}
}

// TestRenewEarly: what makes certificates be renewed at once.
func TestRenewEarly(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newFixture(t, nil)
	def := f.c.Profiles[0]
	other := f.ca("Other CA", pki.KeySpec{Type: "EC", Curve: "P-384"})
	p7 := db.ACMEProfile{Name: "p7", CAID: def.CAID, Validity: tmpl.Validity{N: 70}}
	f.setProfiles(def, p7)
	c := newECClient(f)
	byDefault, do := c.issued(nil)
	named, no := c.issued("default")
	x, xo := c.issued("p7")

	check := func(step, wantDefault, wantNamed, wantX string) {
		t.Helper()
		t.Log(step)
		for _, tt := range []struct {
			crt    *x509.Certificate
			o      order
			reason string
		}{{byDefault, do, wantDefault}, {named, no, wantNamed}, {x, xo, wantX}} {
			if early := f.early(tt.crt, tt.o, tt.reason); early != (tt.reason != "") {
				t.Errorf("%s: %v, want %q", step, early, tt.reason)
			}
		}
	}
	check("nothing", "", "", "")

	// Renamed: who named the default asks for something that is gone.
	renamed := def
	renamed.Name = "web"
	f.setProfiles(renamed, p7)
	check("default renamed", "", db.RenewRemoved, "")
	f.setProfiles(def, p7)
	check("named back", "", "", "")

	moved := p7
	moved.CAID = other
	f.setProfiles(def, moved)
	check("other CA", "", "", db.RenewCA)
	since := f.stored(xo.uri).RenewFrom
	f.configure(func(c *acme.Config) { c.MaxOrders = 7 })
	check("other settings", "", "", db.RenewCA)
	if got := f.stored(xo.uri).RenewFrom; !got.Equal(since) {
		t.Errorf("since %v, was %v", got, since)
	}
	y, yo := c.issued("p7")
	if f.early(y, yo, "") {
		t.Error("the certificate of the new CA should be renewed, too")
	}
	f.setProfiles(def, p7)
	check("the CA back", "", "", "")

	longer, shorter := p7, p7
	longer.Validity.N, shorter.Validity.N = 80, 7
	f.setProfiles(def, longer)
	check("longer", "", "", "")
	f.setProfiles(def, shorter)
	check("shorter", "", "", db.RenewLifetime)
	f.setProfiles(def)
	check("removed", "", "", db.RenewRemoved)
	f.setProfiles(def, p7)
	check("all back", "", "", "")

	// Another default moves those who did not ask.
	p7.Default, def.Default = true, false
	f.setProfiles(def, p7)
	check("other default", db.RenewLifetime, "", "")
	p7.Default, def.Default = false, true
	f.setProfiles(def, p7)

	// By hand: a profile, one order, all.
	renew := func(profile *db.ACMEProfile, o *db.ACMEOrder, want int) {
		t.Helper()
		if n, err := f.d.Handle.RequestACMERenewal(ctx, f.c, profile, o); err != nil || n != want {
			t.Errorf("renewal requested for %d, want %d: %v", n, want, err)
		}
	}
	renew(&p7, nil, 2)
	check("a profile by hand", "", "", db.RenewManual)
	f.setProfiles(def)
	f.setProfiles(def, p7)
	check("stays", "", "", db.RenewManual)
	renew(nil, f.stored(no.uri), 1)
	check("one by hand", "", db.RenewManual, db.RenewManual)
	renew(&def, nil, 2) // the one that named it, and the one that named none
	check("the default by hand", db.RenewManual, db.RenewManual, db.RenewManual)
	renew(nil, nil, 4)
	check("all by hand", db.RenewManual, db.RenewManual, db.RenewManual)

	// Not when there would be no new one.
	if err := f.d.Handle.Delete(ctx, p7.CAID); err != nil {
		t.Fatal(err)
	}
	p7.CAID = other
	f.setProfiles(def, p7)
	check("the default's CA is gone", "", "", db.RenewManual)
	if err := f.d.Handle.Restore(ctx, def.CAID); err != nil {
		t.Fatal(err)
	}
}

func TestRenewRevoked(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newFixture(t, nil)
	def := f.c.Profiles[0]
	c := newECClient(f)
	x, o := c.issued(nil)
	y, yo := c.issued(nil)
	if err := f.d.Handle.Revoke(ctx, f.stored(o.uri).CertID, store.Revocation{Reason: 1}); err != nil {
		t.Fatal(err)
	}
	if _, end, _ := f.renewal(x); !f.early(x, o, acme.RenewRevoked) || !end.Before(time.Now().Add(-time.Hour)) {
		t.Errorf("revoked: the window ends %v", end)
	}
	if f.early(y, yo, "") {
		t.Error("the other one, too")
	}
	// Once the profile has a CA that works, those of the revoked one are due.
	other := f.ca("Other CA", pki.KeySpec{Type: "EC", Curve: "P-384"})
	if err := f.d.Handle.Revoke(ctx, def.CAID, store.Revocation{Reason: 2}); err != nil {
		t.Fatal(err)
	}
	def.CAID = other
	f.setProfiles(def)
	if !f.early(y, yo, acme.RenewCARevoked) {
		t.Error("the certificate of the revoked CA is not renewed early")
	}
	z, zo := c.issued(nil)
	if f.early(z, zo, "") {
		t.Error("the certificate of the new CA should be renewed, too")
	}
}

func TestReplaces(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	c, stranger := newECClient(f), newECClient(f)
	replace := func(c *ecClient, id, name string) (o order, got string, a answer) {
		t.Helper()
		a = c.post(f.url("new-order"), map[string]any{"identifiers": []any{map[string]string{"type": "dns", "value": name}}, "replaces": id})
		var v struct{ Replaces string }
		if json.Unmarshal(a.body, &o); json.Unmarshal(a.body, &v) != nil {
			t.Fatalf("%d %s", a.status, a.body)
		}
		o.uri = a.header.Get("Location")
		return o, v.Replaces, a
	}
	x, xo := c.issued(nil)
	id := acme.CertID(x.Raw)
	if _, _, a := replace(stranger, id, "a.internal"); a.status != http.StatusForbidden || a.typ != "unauthorized" {
		t.Errorf("another account: %d %s", a.status, a.body)
	}
	if _, _, a := replace(c, id, "b.internal"); a.status != http.StatusBadRequest || a.typ != "malformed" {
		t.Errorf("other names: %d %s", a.status, a.body)
	}
	if _, _, a := replace(c, "x", "a.internal"); a.status != http.StatusBadRequest || a.typ != "malformed" {
		t.Errorf("no ID: %d %s", a.status, a.body)
	}
	// Of another CA: not taken as replaced.
	if _, got, a := replace(c, "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE", "a.internal"); a.status != http.StatusCreated || got != "" {
		t.Errorf("unknown: %d %s", a.status, a.body)
	}

	o, got, a := replace(c, id, "a.internal")
	if a.status != http.StatusCreated || got != id {
		t.Fatalf("replaces: %d %s", a.status, a.body)
	}
	if _, _, a := replace(c, id, "a.internal"); a.status != http.StatusConflict || a.typ != "alreadyReplaced" {
		t.Errorf("again: %d %s", a.status, a.body)
	}
	// An order that failed leaves room for the next one.
	if err := f.d.Handle.RejectACMEOrder(context.Background(), f.c, f.stored(o.uri)); err != nil {
		t.Fatal(err)
	}
	o, got, a = replace(c, id, "a.internal")
	if a.status != http.StatusCreated || got != id {
		t.Fatalf("after a failed one: %d %s", a.status, a.body)
	}
	if y, a := c.finish(o); y == nil {
		t.Fatalf("finalize: %d %s", a.status, a.body)
	}
	var v struct{ Replaces string }
	if a := c.post(o.uri, nil); json.Unmarshal(a.body, &v) != nil || v.Replaces != id {
		t.Errorf("the finished order: %d %s", a.status, a.body)
	}
	if _, _, a := replace(c, id, "a.internal"); a.typ != "alreadyReplaced" {
		t.Errorf("replaced: %d %s", a.status, a.body)
	}
	if by, err := f.d.Handle.DB.ACME().ReplacedBy(t.Context(), f.c.ID, id, time.Now()); err != nil || by == nil || by.UUID != f.stored(o.uri).UUID || by.UUID == f.stored(xo.uri).UUID {
		t.Errorf("replaced by %+v %v", by, err)
	}
}
