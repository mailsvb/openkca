package web

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	acmeclient "golang.org/x/crypto/acme"

	"github.com/mailsvb/openkca/internal/acme"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/issuance"
)

// acmeFixture is an estFixture with a browser that has the database open.
type acmeFixture struct {
	*estFixture
	t    *testing.T
	c    *http.Client
	csrf string
}

func newACMEFixture(t *testing.T) *acmeFixture {
	t.Helper()
	fx := &acmeFixture{estFixture: newESTFixture(t), t: t}
	fx.c = client(t, fx.ts)
	fx.csrf = login(t, fx.ts, fx.c)
	fx.post("/db/dev/login", url.Values{"password": {"password1"}})
	return fx
}

func (fx *acmeFixture) post(path string, v url.Values) (*http.Response, string) {
	fx.t.Helper()
	v.Set("csrf", fx.csrf)
	r, err := fx.c.PostForm(fx.ts.URL+path, v)
	if err != nil {
		fx.t.Fatal(err)
	}
	return r, body(fx.t, r)
}

// get returns a page, which must exist.
func (fx *acmeFixture) get(path string) string {
	fx.t.Helper()
	r, err := fx.c.Get(fx.ts.URL + path)
	if err != nil {
		fx.t.Fatal(err)
	}
	b := body(fx.t, r)
	if r.StatusCode != http.StatusOK {
		fx.t.Fatalf("GET %s: %d", path, r.StatusCode)
	}
	return b
}

// connector returns the only ACME connector and its settings.
func (fx *acmeFixture) connector() (*db.Connector, acme.Config) {
	fx.t.Helper()
	snap, err := fx.bg.Get("dev").Handle.Snapshot(context.Background())
	if err != nil {
		fx.t.Fatal(err)
	}
	for _, c := range snap.Connectors {
		if c.Type == db.ConnectorACME {
			cfg, err := acme.Parse([]byte(c.Config))
			if err != nil {
				fx.t.Fatal(err)
			}
			return c, cfg
		}
	}
	fx.t.Fatal("no ACME connector")
	return nil, acme.Config{}
}

// create creates the connector "web" with the form, with the changes in
// mod, and returns its page.
func (fx *acmeFixture) create(mod url.Values) string {
	fx.t.Helper()
	const create = "/db/dev/connectors/new/acme"
	v := formValues(fx.t, fx.get(create), "connector")
	v.Set("c.name", "Web servers")
	v.Set("c.label", "web")
	v.Set("c.ca", strconv.FormatInt(fx.caID, 10))
	v.Set("action", "save")
	for k, l := range mod {
		v[k] = l
	}
	r, page := fx.post(create, v)
	if r.StatusCode != http.StatusSeeOther {
		fx.t.Fatalf("create: %d %s", r.StatusCode, page)
	}
	return r.Header.Get("Location")
}

func (fx *acmeFixture) client() *acmeclient.Client {
	fx.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		fx.t.Fatal(err)
	}
	return &acmeclient.Client{Key: key, HTTPClient: fx.ts.Client(), DirectoryURL: fx.ts.URL + "/acme/web/directory"}
}

func TestACMEConnectorForm(t *testing.T) {
	ctx := context.Background()
	fx := newACMEFixture(t)
	if page := fx.get("/db/dev/connectors"); !strings.Contains(page, `/connectors/new/acme"`) || !strings.Contains(page, `/connectors/new/est"`) {
		t.Error("the list does not offer both types")
	}
	const create = "/db/dev/connectors/new/acme"
	form := fx.get(create)
	for _, want := range []string{"8.8.8.8, 9.9.9.9, 1.1.1.1", "they do not know such names", `name="a.ch.tls-alpn-01" value="1" checked`} {
		if !strings.Contains(form, want) {
			t.Errorf("new form lacks %q", want)
		}
	}
	for _, not := range []string{`name="c.password"`, `name="c.email"`, `name="c.rmode.0"`, `name="c.unlisted"`} {
		if strings.Contains(form, not) {
			t.Errorf("new form has %s", not)
		}
	}

	// The form's defaults are the connector's, saved unchanged.
	page := fx.create(nil)
	c, cfg := fx.connector()
	want := acme.Default()
	if c.Label != "web" || !slices.Equal(cfg.DNS, want.DNS) || cfg.OrderHours != 24 || cfg.RetrySeconds != 60 || cfg.CleanCerts != 30 ||
		cfg.CleanOrders != 90 || cfg.SAN.Max != 100 || cfg.EAB || len(cfg.Challenges) != 3 || !cfg.SAN.CopySANToCN || cfg.SAN.CopyCN ||
		cfg.Profile.Validity != want.Profile.Validity || !slices.Equal(cfg.Profile.Ext.EKU, want.Profile.Ext.EKU) {
		t.Errorf("connector %+v, settings %+v", c, cfg)
	}
	view := fx.get(page)
	if !strings.Contains(view, "https://"+strings.TrimPrefix(fx.ts.URL, "https://")+"/acme/web/directory") || !strings.Contains(view, "certbot") {
		t.Error("the page does not show the directory URL")
	}
	if strings.Contains(view, "simpleenroll") || strings.Contains(view, page+"/password") {
		t.Error("the page has parts of an EST connector")
	}
	if list := fx.get("/db/dev/connectors"); !strings.Contains(list, "/acme/web/directory") || !strings.Contains(list, "Active") {
		t.Error("the connector is not listed as active")
	}
	if _, err := fx.client().Register(ctx, &acmeclient.Account{}, acmeclient.AcceptTOS); err != nil {
		t.Errorf("register: %v", err)
	}

	// Everything on the form is stored and shown again.
	v := formValues(t, fx.get(page+"/edit"), "connector")
	v.Set("action", "addrule")
	_, form = fx.post(page+"/edit", v)
	v = formValues(t, form, "connector")
	for k, x := range map[string]string{"a.eab": "1", "a.terms": "https://ca.example.org/terms", "a.dns": "10.0.0.1, system", "a.networks": "10.0.0.0/8",
		"a.hours": "48", "a.retry": "120", "a.maxorders": "5", "a.cleanorders": "0", "a.cleancerts": "7", "c.max": "3",
		"c.rattr.0": "O", "c.rvalue.0": "Home Lab", "c.dnspat": "*.example.com"} {
		v.Set(k, x)
	}
	v.Del("a.ch.tls-alpn-01")
	v.Set("action", "save")
	if r, b := fx.post(page+"/edit", v); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("edit: %d %s", r.StatusCode, b)
	}
	_, cfg = fx.connector()
	if !cfg.EAB || cfg.Terms != "https://ca.example.org/terms" || strings.Join(cfg.DNS, " ") != "10.0.0.1 system" || cfg.Networks[0] != "10.0.0.0/8" ||
		cfg.OrderHours != 48 || cfg.RetrySeconds != 120 || cfg.MaxOrders != 5 || cfg.CleanOrders != 0 || cfg.CleanCerts != 7 || cfg.SAN.Max != 3 ||
		len(cfg.Challenges) != 2 || !slices.Equal(cfg.Subject.Rules, []issuance.DNRule{{Attr: "CN", Mode: "optional"}, {Attr: "O", Mode: "fixed", Value: "Home Lab"}}) {
		t.Errorf("edited: %+v", cfg)
	}
	again := formValues(t, fx.get(page+"/edit"), "connector")
	for _, k := range []string{"a.eab", "a.terms", "a.dns", "a.hours", "c.rattr.0", "c.rvalue.0", "a.ch.dns-01"} {
		if again.Get(k) != v.Get(k) {
			t.Errorf("%s shown as %q, want %q", k, again.Get(k), v.Get(k))
		}
	}
	if again.Has("a.ch.tls-alpn-01") {
		t.Error("tls-alpn-01 shown as on")
	}

	// Mistakes are shown with the form as typed.
	for name, tt := range map[string]struct{ key, value, want string }{
		"hours":      {"a.hours", "0", "order lifetime"},
		"DNS server": {"a.dns", "dns.example.org", "not the IP address"},
		"network":    {"a.networks", "10.0.0.0/99", "bad network"},
		"terms":      {"a.terms", "ftp://x", "not a web address"},
	} {
		v := formValues(t, fx.get(page+"/edit"), "connector")
		v.Set(tt.key, tt.value)
		v.Set("action", "save")
		r, b := fx.post(page+"/edit", v)
		if r.StatusCode != http.StatusBadRequest || !strings.Contains(b, tt.want) || formValues(t, b, "connector").Get(tt.key) != tt.value {
			t.Errorf("%s: %d, or the form lost the value", name, r.StatusCode)
		}
	}

	// Subject entries the database requires must be there.
	h := fx.bg.Get("dev").Handle
	if err := h.SetSettings(ctx, map[string]string{"mandatory_dn": "CN,C"}); err != nil {
		t.Fatal(err)
	}
	v = formValues(t, fx.get(page+"/edit"), "connector")
	v.Set("action", "save")
	if r, b := fx.post(page+"/edit", v); r.StatusCode != http.StatusBadRequest || !strings.Contains(b, "the database requires C ") {
		t.Errorf("mandatory entry missing: %d", r.StatusCode)
	}
	v.Set("c.rattr.1", "C")
	v.Set("c.rvalue.1", "DE")
	if r, _ := fx.post(page+"/edit", v); r.StatusCode != http.StatusSeeOther {
		t.Errorf("mandatory entry set: %d", r.StatusCode)
	}

	// Deleting says what goes with it.
	if menu := fx.get(page + "/menu"); !strings.Contains(menu, "accounts (1) and orders (0)") {
		t.Error("the delete dialog does not count the accounts")
	}
	fx.post(page+"/delete", url.Values{"confirm": {"web"}})
	if snap, _ := h.Snapshot(ctx); len(snap.Connectors) != 0 {
		t.Error("not deleted")
	}
}
