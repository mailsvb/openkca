package web

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	acmeclient "golang.org/x/crypto/acme"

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
		"PQ CA · ML-DSA-65", "Device CA · ECDSA P-256", "With one profile, clients see none")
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
	} {
		if r, b := press(create, page, "save", mod); r.StatusCode != http.StatusBadRequest || !strings.Contains(b, want) {
			t.Errorf("%v: %d, want %q", mod, r.StatusCode, want)
		}
	}
	filled := map[string]string{"p.1.name": " pq ", "p.1.ca": strconv.FormatInt(pq, 10), "p.1.n": "160", "p.1.unit": "h", "p.default": "1"}
	r, b := press(create, page, "save", filled)
	if r.StatusCode != http.StatusSeeOther {
		t.Fatalf("save: %d %s", r.StatusCode, b)
	}
	c, cfg := fx.connector()
	first := db.ACMEProfile{Name: "default", CAID: fx.caID, Validity: tmpl.Validity{N: 47}}
	second := db.ACMEProfile{Name: "pq", Default: true, CAID: pq, Validity: tmpl.Validity{N: 160, Unit: tmpl.Hours}}
	if len(c.Profiles) != 2 || c.Profiles[0] != first || c.Profiles[1] != second || c.CAID != 0 || cfg.Profile.Validity != defaultACMELifetime {
		t.Fatalf("saved %+v, %+v", c, cfg.Profile.Validity)
	}
	home := "/db/dev/connectors/" + strconv.FormatInt(c.ID, 10)
	fx.wants("connector", fx.get(home), "<strong>pq</strong>", "160 hours", "47 days", ">PQ CA</a>", ">Device CA</a>")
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
	fx.wants("edit", page, `name="p.tab" value="0"`, `name="p.default" value="1" checked`)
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
