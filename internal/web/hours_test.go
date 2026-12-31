package web

import (
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/est"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/tmpl"
)

// TestHours makes a certificate that is valid for hours, renews it and makes
// a template of it, and sets such a validity for an EST connector.
func TestHours(t *testing.T) {
	fx := newACMEFixture(t)
	certs := func() []*db.Cert {
		t.Helper()
		snap, err := fx.bg.Get("dev").Handle.Snapshot(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return snap.Certs
	}
	period := func(c *db.Cert) time.Duration { return c.NotAfter.Sub(c.NotBefore) }
	form := url.Values{"action": {"create"}, "keymode": {"new"}, "newkey": {"EC:P-256"}, "signer": {"self"}, "name": {"short"},
		"subj.0.key": {"CN"}, "subj.0.val": {"short"}, "ca": {"2"}, "subkey": {"1"}, "hash": {"sha256"},
		"notbefore": {time.Now().UTC().Format("2006-01-02T15:04")}, "validn": {"6"}, "validunit": {"h"}, "midnight": {"1"}}
	r, b := fx.post("/db/dev/new/cert", form)
	l := certs()
	c := l[len(l)-1]
	if c.Name != "short" || period(c) != 6*time.Hour {
		t.Fatalf("%d %s: %s valid for %v", r.StatusCode, b, c.Name, period(c))
	}
	item := "/db/dev/item/" + strconv.FormatInt(c.ID, 10)

	// The renewal offers six hours, too.
	page := fx.get(item + "/renew")
	from, _ := time.Parse("2006-01-02T15:04", between(page, `name="notbefore" value="`, `"`))
	to, _ := time.Parse("2006-01-02T15:04", between(page, `name="notafter" value="`, `"`))
	if to.Sub(from) != 6*time.Hour {
		t.Errorf("the renewal offers %s to %s", from, to)
	}
	// A template made of the certificate keeps them.
	r, _ = fx.post(item+"/to-template", url.Values{})
	loc := r.Header.Get("Location")
	edit := fx.get(strings.Split(loc, "?")[0] + "/edit")
	if v := formValues(t, edit, "editor"); v.Get("validn") != "6" || v.Get("validunit") != "h" {
		t.Errorf("template of the certificate: %s %s", v.Get("validn"), v.Get("validunit"))
	}

	// An EST connector.
	v := formValues(t, fx.get("/db/dev/connectors/new/est"), "connector")
	for k, x := range map[string]string{"c.name": "Short", "c.label": "short", "c.password": "0123456789ab", "validn": "1", "validunit": "h", "action": "save"} {
		v.Set(k, x)
	}
	if r, b := fx.post("/db/dev/connectors/new/est", v); r.StatusCode >= 400 {
		t.Fatalf("%d %s", r.StatusCode, b)
	}
	snap, _ := fx.bg.Get("dev").Handle.Snapshot(t.Context())
	cfg, err := est.Parse([]byte(snap.Connectors[0].Config))
	if want := (tmpl.Validity{N: 1, Unit: tmpl.Hours}); err != nil || cfg.Profile.Validity != want {
		t.Errorf("validity %+v %v", cfg.Profile.Validity, err)
	}
	csr, _ := newCSR(t, pki.KeySpec{Type: "EC", Curve: "P-256"}, "a.internal", "a.internal")
	if r := estPost(t, fx.c, fx.ts.URL+"/.well-known/est/short/simpleenroll", "est", "0123456789ab", csr); r.StatusCode != 200 {
		t.Fatalf("enroll: %d %s", r.StatusCode, body(t, r))
	}
	l = certs()
	c = l[len(l)-1]
	// Backdating is limited to half the hour.
	if age := time.Since(c.NotBefore); period(c) != time.Hour || age < 29*time.Minute || age > 32*time.Minute {
		t.Errorf("valid for %v, since %v", period(c), age)
	}
}
