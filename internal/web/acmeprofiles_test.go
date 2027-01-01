package web

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	acmeclient "golang.org/x/crypto/acme"

	"github.com/mailsvb/openkca/internal/acme"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/store"
	"github.com/mailsvb/openkca/internal/tmpl"
)

// pqCA adds a CA with an ML-DSA key to the database.
func (fx *acmeFixture) pqCA() int64 {
	fx.t.Helper()
	d := fx.bg.Get("dev")
	id, err := d.Handle.Issue(context.Background(), store.IssueParams{Name: "PQ CA", Subject: []pki.DNAttr{{Name: "CN", Value: "PQ CA"}},
		NewKey: &pki.KeySpec{Type: "ML-DSA", Param: "ML-DSA-65"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(2, 0, 0),
		Ext: pki.ExtSpec{CA: 1, BCCritical: true, SubKey: true, AuthKey: true, KeyUse: 1<<5 | 1<<6, KUCritical: true}}, d.Keyring())
	if err != nil {
		fx.t.Fatal(err)
	}
	return id
}

// TestProfileTabs adds, fills, changes and removes profiles in the form, by
// the buttons that work without JavaScript, and saves them.
func TestProfileTabs(t *testing.T) {
	fx := newACMEFixture(t)
	pq := fx.pqCA()
	const create = "/db/dev/connectors/new/acme"
	page := fx.get(create)
	fx.wants("new form", page, `role="tab" id="ptab-0"`, `name="p.0.name" value="default"`, `name="p.default" value="0" checked`,
		"PQ CA · ML-DSA-65", "Device CA · ECDSA P-256 · weak key</option>", "With one profile, clients see none", ">% of the lifetime</span>")
	for _, not := range []string{`name="c.ca"`, `name="validn"`, `name="midnight"`, `name="noexpiry"`, "rmprofile-", "ptab-1"} {
		if strings.Contains(page, not) {
			t.Errorf("new form has %s", not)
		}
	}
	// press sends the form of a page with one of its buttons.
	press := func(path, page, action string, mod map[string]string) (*http.Response, string) {
		t.Helper()
		v := formValues(t, page, "connector")
		for k, x := range mod {
			v.Set(k, x)
		}
		v.Set("action", action)
		return fx.post(path, v)
	}
	_, page = press(create, page, "addprofile", map[string]string{"c.name": "Web", "c.label": "web", "p.0.ca": strconv.FormatInt(fx.caID, 10), "p.0.n": "47"})
	fx.wants("after adding", page, `name="c.name" value="Web"`, `name="p.0.n" value="47"`, `name="p.1.name" value=""`, `name="p.count" value="2"`,
		`name="p.tab" value="1"`, `id="ppanel-0" aria-labelledby="ptab-0" hidden`, "data-swap-focus", "New profile", "rmprofile-1")

	// Nothing wrong is saved; the tab with the first problem opens.
	r, page := press(create, page, "save", map[string]string{"p.tab": "0"})
	fx.wants("without a name", page, "a profile needs a name", `name="p.tab" value="1"`)
	if r.StatusCode != http.StatusBadRequest {
		t.Errorf("without a name: %d", r.StatusCode)
	}
	for want, mod := range map[string]map[string]string{
		"more than one profile is named": {"p.1.name": "DEFAULT"},
		"may only have letters":          {"p.1.name": "a b"},
		"the lifetime of the profile":    {"p.1.name": "pq", "p.1.n": "0"},
		"the CA of the profile":          {"p.1.name": "pq", "p.1.ca": "999999"},
		"after 10 to 90 percent":         {"p.1.name": "pq", "p.1.renew": "95"},
		"can renew after 10 to 90":       {"p.1.name": "pq", "p.1.renew": "half"},
	} {
		if r, b := press(create, page, "save", mod); r.StatusCode != http.StatusBadRequest || !strings.Contains(b, want) {
			t.Errorf("%v: %d, want %q", mod, r.StatusCode, want)
		}
	}
	filled := map[string]string{"p.1.name": " pq ", "p.1.ca": strconv.FormatInt(pq, 10), "p.1.n": "160", "p.1.unit": "h", "p.1.renew": "40", "p.default": "1"}
	r, b := press(create, page, "save", filled)
	if r.StatusCode != http.StatusSeeOther {
		t.Fatalf("save: %d %s", r.StatusCode, b)
	}
	c, cfg := fx.connector()
	first := db.ACMEProfile{Name: "default", CAID: fx.caID, Validity: tmpl.Validity{N: 47}}
	second := db.ACMEProfile{Name: "pq", Default: true, CAID: pq, Validity: tmpl.Validity{N: 160, Unit: tmpl.Hours}, RenewPercent: 40}
	if len(c.Profiles) != 2 || c.Profiles[0] != first || c.Profiles[1] != second || c.CAID != 0 || cfg.Profile.Validity != defaultACMELifetime {
		t.Fatalf("saved %+v, %+v", c, cfg.Profile.Validity)
	}
	home := "/db/dev/connectors/" + strconv.FormatInt(c.ID, 10)
	fx.wants("connector", fx.get(home), "<strong>pq</strong>", "160 hours · renewed after 40% of it", "47 days", ">PQ CA</a>", ">Device CA</a>")
	fx.wants("list", fx.get("/db/dev/connectors"), "Device CA, PQ CA")

	// An order shows its profile, here the default one.
	cl := fx.client()
	if _, err := cl.Register(t.Context(), &acmeclient.Account{}, acmeclient.AcceptTOS); err != nil {
		t.Fatal(err)
	}
	o, err := cl.AuthorizeOrder(t.Context(), acmeclient.DomainIDs("nas.internal"))
	if err != nil {
		t.Fatal(err)
	}
	fx.wants("orders", fx.get(home+"/orders"), "<th>Profile</th>", "<td>pq</td>")
	fx.wants("order", fx.get(home+"/orders/"+o.URI[strings.LastIndex(o.URI, "/")+1:]), "<dt>Profile</dt><dd>pq", "PQ CA · 160 hours")

	// Changing tabs keeps everything; the default moves on when its tab goes.
	edit := home + "/edit"
	page = fx.get(edit)
	fx.wants("edit", page, `name="p.1.renew" value="40"`, `name="p.0.renew" value=""`, `name="p.tab" value="0"`, `name="p.default" value="1" checked`)
	_, page = press(edit, page, "tab-1", nil)
	fx.wants("the other tab", page, `name="p.tab" value="1"`, `id="ppanel-0" aria-labelledby="ptab-0" hidden`, `name="p.0.n" value="47"`)
	// A purpose with a validity of its own does not touch the lifetimes.
	_, page = press(edit, page, "apply", map[string]string{"template": "p:tls-server"})
	fx.wants("applied", page, `name="p.0.n" value="47"`, `name="p.1.n" value="160"`, `name="c.preset" value="p:tls-server"`)
	_, page = press(edit, page, "rmprofile-1", nil)
	fx.wants("removed", page, `name="p.count" value="1"`, `name="p.default" value="0" checked`)
	if r, b := press(edit, page, "rmprofile-0", nil); r.StatusCode != http.StatusOK || !strings.Contains(b, `name="p.count" value="1"`) {
		t.Error("the only profile was removed")
	}
	if r, b := press(edit, page, "save", nil); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("save: %d %s", r.StatusCode, b)
	}
	first.Default = true
	if c, cfg = fx.connector(); len(c.Profiles) != 1 || c.Profiles[0] != first || cfg.Preset != "p:tls-server" {
		t.Errorf("saved %+v, preset %q", c.Profiles, cfg.Preset)
	}
	if b := fx.get(home); strings.Contains(b, "<strong>default</strong>") || !strings.Contains(b, "47 days") {
		t.Error("the connector's page with one profile")
	}
	// No more than MaxProfiles.
	page = fx.get(edit)
	for range store.MaxProfiles + 2 {
		_, page = press(edit, page, "addprofile", nil)
	}
	if !strings.Contains(page, `name="p.count" value="20"`) || strings.Contains(page, `value="addprofile"`) {
		t.Error("too many profiles")
	}
}

// TestProfileCAs shows what happens to a connector when the CA of a profile
// goes to the trash.
func TestProfileCAs(t *testing.T) {
	fx := newACMEFixture(t)
	pq := fx.pqCA()
	page := fx.create(url.Values{"p.count": {"2"}, "p.1.name": {"pq"}, "p.1.ca": {strconv.FormatInt(pq, 10)}, "p.1.n": {"6"}, "p.1.unit": {"h"},
		"crldist": {"URI:http://crl.example.org/device.crl"}})
	fx.wants("typed addresses", fx.get(page), "typed by hand")
	fx.wants("typed addresses in the form", fx.get(page+"/edit"), "typed by hand")
	if b := fx.get(page); strings.Contains(b, "are not offered") {
		t.Error("a warning while all CAs can sign")
	}
	h := fx.bg.Get("dev").Handle
	if err := h.Delete(t.Context(), pq); err != nil {
		t.Fatal(err)
	}
	fx.wants("connector", fx.get(page), "are not offered: pq.", "Missing or in the trash", "Not offered")
	fx.wants("list", fx.get("/db/dev/connectors"), "Active", "are not offered: pq.")
	fx.wants("form", fx.get(page+"/edit"), "Missing or in the trash")

	// Switching the connector off and on does not lose the CA.
	fx.post(page+"/toggle", url.Values{})
	fx.post(page+"/toggle", url.Values{})
	if err := h.Restore(t.Context(), pq); err != nil {
		t.Fatal(err)
	}
	if b := fx.get(page); strings.Contains(b, "are not offered") || !strings.Contains(b, ">PQ CA</a>") {
		t.Error("the restored CA is not used again")
	}
}

// TestRenewEarly asks for renewals from the connector's page, the list and
// an order's page, which shows the window and what replaced what.
func TestRenewEarly(t *testing.T) {
	ctx := t.Context()
	fx := newACMEFixture(t)
	home := fx.create(nil)
	cl := fx.client()
	if _, err := cl.Register(ctx, &acmeclient.Account{}, acmeclient.AcceptTOS); err != nil {
		t.Fatal(err)
	}
	h := fx.bg.Get("dev").Handle
	c, _ := fx.connector()
	issue := func() (page string, o *db.ACMEOrder) {
		t.Helper()
		no, err := cl.AuthorizeOrder(ctx, acmeclient.DomainIDs("nas.internal"))
		if err != nil {
			t.Fatal(err)
		}
		o = fx.order()
		page = home + "/orders/" + o.UUID
		if b := fx.get(page); strings.Contains(b, "/renew") || strings.Contains(b, "To be renewed") {
			t.Error("an open order can be renewed")
		}
		if b := fx.follow(page+"/renew", url.Values{}); !strings.Contains(b, "the state has changed") {
			t.Error("an open order was renewed")
		}
		if err := h.AcceptACMEOrder(ctx, c, o); err != nil {
			t.Fatal(err)
		}
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{"nas.internal"}}, key)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := cl.CreateOrderCert(ctx, no.FinalizeURL, der, true); err != nil {
			t.Fatal(err)
		}
		return page, fx.order()
	}
	order, o := issue()
	// Two thirds of the lifetime, of which the backdated hour has passed.
	due := o.Finished.Add((90*24 - 1) * time.Hour * 2 / 3)
	fx.wants("order", fx.get(order), "<dt>To be renewed</dt><dd>"+due.UTC().Format("2006-01-02"), "dlg-renew")
	fx.wants("dialog", fx.get(order+"?dialog=renew"), `id="dlg-renew" aria-labelledby="dlg-renew-h" open`)
	fx.wants("renewed", fx.follow(order+"/renew", url.Values{}), "The client is asked to renew", "Early: the administrator asked for it",
		time.Now().UTC().Format("2006-01-02")+" ")

	page := fx.get(home + "?dialog=renew")
	fx.wants("connector", page, `id="dlg-renew" aria-labelledby="dlg-renew-h" open`)
	if strings.Contains(page, `name="profile"`) {
		t.Error("asks for the profile when there is one")
	}
	fx.wants("connector", fx.follow(home+"/renew", url.Values{}), "renew their certificates early: 1.")
	fx.wants("row menu", fx.get(home+"/menu?back="+url.QueryEscape("/db/dev/connectors")), "row-renew")
	if r, _ := fx.post(home+"/renew", url.Values{"back": {"/db/dev/connectors"}}); r.Header.Get("Location") != "/db/dev/connectors?n=1&notice=renew" {
		t.Errorf("from the list: %q", r.Header.Get("Location"))
	}
	fx.wants("list", fx.get("/db/dev/connectors?n=1&notice=renew"), "renew their certificates early: 1.")
	if r, _ := fx.post(home+"/renew", url.Values{"profile": {"x"}}); r.StatusCode != http.StatusNotFound {
		t.Errorf("unknown profile: %d", r.StatusCode)
	}
	cc := *c
	cc.Profiles = append(slices.Clone(c.Profiles), db.ACMEProfile{Name: "short", CAID: fx.caID, Validity: tmpl.Validity{N: 7}})
	if err := h.SaveConnector(ctx, &cc, ""); err != nil {
		t.Fatal(err)
	}
	fx.wants("with profiles", fx.get(home), `<option value="short">Profile short</option>`)
	fx.wants("a profile", fx.follow(home+"/renew", url.Values{"profile": {"short"}}), "renew their certificates early: 0.")
	fx.wants("audit log", fx.get("/db/dev/audit"), "ACME clients asked to renew early")

	// The next one names what it replaces.
	snap, err := h.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	next, no := issue()
	if err := h.DB.Write(ctx, func(tx *db.Tx) error {
		_, err := tx.ExecContext(ctx, "UPDATE acme_orders SET replaces=? WHERE id=?", acme.CertID(certByID(snap, o.CertID).DER), no.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	b := fx.get(order)
	fx.wants("replaced", b, "<dt>Replaced by</dt><dd><a href=\""+next+"\">")
	if strings.Contains(b, "To be renewed") {
		t.Error("a replaced certificate should be renewed")
	}
	fx.wants("replaces", fx.get(next), "<dt>Replaces the certificate of</dt><dd><a href=\""+order+"\">", "To be renewed")
	if err := h.Delete(ctx, o.CertID); err != nil {
		t.Fatal(err)
	}
	if b := fx.get(order); strings.Contains(b, "/renew") {
		t.Error("a certificate in the trash can be renewed")
	}
	fx.get(next)

	// Without the key identifier nobody can ask.
	const warning = "no authority key identifier"
	if b := fx.get(home) + fx.get(home+"/edit"); strings.Contains(b, warning) {
		t.Error("warns about the key identifier")
	}
	cfg, err := acme.Parse([]byte(cc.Config))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Profile.Ext.AuthKey = false
	j, err := cfg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	cc.Config = string(j)
	if err := h.SaveConnector(ctx, &cc, ""); err != nil {
		t.Fatal(err)
	}
	fx.wants("connector", fx.get(home), warning)
	fx.wants("form", fx.get(home+"/edit"), warning)
}

// TestWeakCA: the connector's page names the CAs with a weak key.
func TestWeakCA(t *testing.T) {
	fx := newACMEFixture(t)
	pq := fx.pqCA()
	page := fx.create(url.Values{"p.count": {"2"}, "p.1.name": {"pq"}, "p.1.ca": {strconv.FormatInt(pq, 10)}, "p.1.n": {"30"}, "p.1.unit": {"d"}})
	fx.wants("connector", fx.get(page), "considered weak today: Device CA.")
}
