package web

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"html"
	"io"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	acmeclient "golang.org/x/crypto/acme"

	"github.com/mailsvb/openkca/internal/acme"
	"github.com/mailsvb/openkca/internal/acme/acmetest"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/issuance"
	"github.com/mailsvb/openkca/internal/pki"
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
	v.Set("p.0.ca", strconv.FormatInt(fx.caID, 10))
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

// TestConnectorPage: the page of every connector shows the same about its
// endpoint and nothing more; an ACME connector's has its figures there too.
func TestConnectorPage(t *testing.T) {
	ctx := context.Background()
	fx := newACMEFixture(t)
	page := fx.create(nil)
	acmeC, _ := fx.connector()
	password := fx.createConnector(t, nil)
	fx.csrf = csrfRE.FindStringSubmatch(fx.get(page))[1] // it signed in anew
	snap, err := fx.bg.Get("dev").Handle.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	estC := snap.ConnectorByLabel(db.ConnectorEST, "devices")
	// Each connector issues one certificate, which the page does not list.
	csr, _ := newCSR(t, pki.KeySpec{Type: "EC", Curve: "P-256"}, "dev1.example.com")
	if r := estPost(t, fx.ts.Client(), fx.ts.URL+"/.well-known/est/devices/simpleenroll", "est", password, csr); r.StatusCode != http.StatusOK {
		t.Fatalf("enroll: %d", r.StatusCode)
	}
	estPage := fmt.Sprintf("/db/dev/connectors/%d", estC.ID)
	terms := regexp.MustCompile(`<dt>([^<]*)</dt>`)
	fields := func(b string) (out []string) {
		for _, m := range terms.FindAllStringSubmatch(between(b, `<section class="card" id="endpoint"`, "</section>"), -1) {
			out = append(out, m[1])
		}
		return out
	}
	want := []string{"URL", "Issuing CA", "Status", "Last used"}
	for path, url := range map[string]string{page: "/acme/web/directory", estPage: "/.well-known/est/devices/"} {
		b := fx.get(path)
		if got := fields(b); !slices.Equal(got, want) {
			t.Errorf("%s shows %q", path, got)
		}
		if !strings.Contains(b, url+`</span>`) || !strings.Contains(b, `data-copy="endpoint-url"`) {
			t.Errorf("%s: no address to copy", path)
		}
		main := between(b, `<main`, "</main>")
		if n := strings.Count(main, `<section class="card"`); n != 1 {
			t.Errorf("%s has %d sections", path, n)
		}
		for _, not := range []string{"dev1.example.com", "<textarea", "Try it", "certbot", "curl "} {
			if strings.Contains(main, not) {
				t.Errorf("%s has %q", path, not)
			}
		}
	}
	if !strings.Contains(fx.get(page), `<span class="muted">never</span>`) || strings.Contains(fx.get(estPage), `<span class="muted">never</span>`) {
		t.Error("when the connectors were last used")
	}

	// The figures, of this connector only.
	if strings.Contains(fx.get(estPage), `class="stat"`) {
		t.Error("an EST connector has figures")
	}
	fx.post(page+"/eab", url.Values{"keyname": {"one"}})
	fx.post(page+"/eab", url.Values{"keyname": {"two"}})
	cl := fx.client()
	if _, err := cl.Register(ctx, &acmeclient.Account{}, acmeclient.AcceptTOS); err != nil {
		t.Fatal(err)
	}
	b := fx.get(page)
	for what, n := range map[string]string{"accounts": "1", "orders": "0", "eab": "2"} {
		if !strings.Contains(between(b, `<a class="stat" href="`+page+`/`+what+`"`, "</a>"), `<span class="num">`+n+`</span>`) {
			t.Errorf("%s: not %s", what, n)
		}
	}
	if a, o, k, err := fx.bg.Get("dev").Handle.DB.ACME().Counts(ctx, estC.ID); err != nil || a+o+k != 0 {
		t.Errorf("figures of connector %d: %d %d %d %v, not of %d", estC.ID, a, o, k, err, acmeC.ID)
	}

	// A generated password is shown once, with the user name it is for.
	_, b = fx.post(estPage+"/password", url.Values{})
	if m := passwordRE.FindStringSubmatch(b); m == nil || !strings.Contains(b, `<dd class="mono">est</dd>`) || strings.Contains(fx.get(estPage), m[1]) {
		t.Error("the new password")
	}
}

// formWith reads the connector form of a page and changes one field.
func formWith(t *testing.T, page, field, value string) url.Values {
	t.Helper()
	v := formValues(t, page, "connector")
	if !v.Has(field) {
		t.Fatalf("the form has no %s", field)
	}
	v.Set(field, value)
	v.Set("action", "save")
	return v
}

func TestACMEConnectorForm(t *testing.T) {
	ctx := context.Background()
	fx := newACMEFixture(t)
	if page := fx.get("/db/dev/connectors"); !strings.Contains(page, `/connectors/new/acme"`) || !strings.Contains(page, `/connectors/new/est"`) {
		t.Error("the list does not offer both types")
	}
	const create = "/db/dev/connectors/new/acme"
	form := fx.get(create)
	for _, want := range []string{"8.8.8.8, 9.9.9.9, 1.1.1.1", `id="a-publicdns" hidden>`, `name="a.termsreq" value="1" checked`, `name="a.systemdns" value="1" checked`,
		`name="a.ch.tls-alpn-01" value="1" checked`} {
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
	if c.Label != "web" || !slices.Equal(cfg.DNS, want.DNS) || cfg.OrderHours != 24 || cfg.RetrySeconds != 15 || cfg.RecheckSeconds != 90 || cfg.ProofHours != 24 || !cfg.TermsRequired || !cfg.SystemDNS || cfg.CleanCerts != 30 ||
		cfg.CleanOrders != 90 || cfg.SAN.Max != 100 || cfg.EAB || len(cfg.Challenges) != 3 || !cfg.SAN.CopySANToCN || cfg.SAN.CopyCN ||
		cfg.Profile.Validity != want.Profile.Validity || cfg.Backdate != 60 || !slices.Equal(cfg.Profile.Ext.EKU, want.Profile.Ext.EKU) {
		t.Errorf("connector %+v, settings %+v", c, cfg)
	}
	fx.post(page+"/edit", formWith(t, fx.get(page+"/edit"), "c.backdate", "15"))
	if _, cfg := fx.connector(); cfg.Backdate != 15 {
		t.Errorf("validity starts %d minutes earlier, want 15", cfg.Backdate)
	}
	if _, b := fx.post(page+"/edit", formWith(t, fx.get(page+"/edit"), "c.backdate", "1441")); !strings.Contains(b, "between 0 and 1440") {
		t.Error("backdating by more than a day is not refused")
	}
	view := fx.get(page)
	if !strings.Contains(view, "https://"+strings.TrimPrefix(fx.ts.URL, "https://")+"/acme/web/directory</span>") {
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
	for k, x := range map[string]string{"a.eab": "1", "a.terms": "https://ca.example.org/terms", "a.dns": "10.0.0.1, 10.0.0.2", "a.networks": "10.0.0.0/8",
		"a.hours": "48", "a.retry": "120", "a.recheck": "300", "a.proofhours": "12", "a.maxorders": "5", "a.cleanorders": "0", "a.cleancerts": "7", "c.max": "3",
		"c.rattr.0": "O", "c.rvalue.0": "Home Lab", "c.dnspat": "*.example.com"} {
		v.Set(k, x)
	}
	for _, k := range []string{"a.ch.tls-alpn-01", "a.termsreq", "a.systemdns"} {
		v.Del(k)
	}
	v.Set("action", "save")
	if r, b := fx.post(page+"/edit", v); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("edit: %d %s", r.StatusCode, b)
	}
	_, cfg = fx.connector()
	if !cfg.EAB || cfg.Terms != "https://ca.example.org/terms" || strings.Join(cfg.DNS, " ") != "10.0.0.1 10.0.0.2" || cfg.TermsRequired || cfg.SystemDNS || cfg.Networks[0] != "10.0.0.0/8" ||
		cfg.OrderHours != 48 || cfg.RetrySeconds != 120 || cfg.RecheckSeconds != 300 || cfg.ProofHours != 12 || cfg.MaxOrders != 5 || cfg.CleanOrders != 0 || cfg.CleanCerts != 7 || cfg.SAN.Max != 3 ||
		len(cfg.Challenges) != 2 || !slices.Equal(cfg.Subject.Rules, []issuance.DNRule{{Attr: "CN", Mode: "optional"}, {Attr: "O", Mode: "fixed", Value: "Home Lab"}}) {
		t.Errorf("edited: %+v", cfg)
	}
	again := formValues(t, fx.get(page+"/edit"), "connector")
	for _, k := range []string{"a.eab", "a.terms", "a.dns", "a.hours", "c.rattr.0", "c.rvalue.0", "a.ch.dns-01"} {
		if again.Get(k) != v.Get(k) {
			t.Errorf("%s shown as %q, want %q", k, again.Get(k), v.Get(k))
		}
	}
	for _, k := range []string{"a.ch.tls-alpn-01", "a.termsreq", "a.systemdns"} {
		if again.Has(k) {
			t.Errorf("%s shown as on", k)
		}
	}
	// Only public servers, for the internal names of the default patterns.
	v = formValues(t, fx.get(page+"/edit"), "connector")
	v.Set("a.dns", "9.9.9.9")
	v.Set("c.dnspat", "*.internal")
	v.Set("action", "save")
	if r, b := fx.post(page+"/edit", v); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("public DNS: %d %s", r.StatusCode, b)
	}
	fx.wants("page with public DNS servers", fx.get(page), "they do not know such names")
	fx.wants("form with public DNS servers", fx.get(page+"/edit"), `id="a-publicdns">`)

	// Mistakes are shown with the form as typed.
	for name, tt := range map[string]struct{ key, value, want string }{
		"hours":      {"a.hours", "0", "order lifetime"},
		"DNS server": {"a.dns", "dns.example.org", "not the IP address"},
		"system":     {"a.dns", "10.0.0.1, system", "switch on the system"},
		"recheck":    {"a.recheck", "1", "between 10 and 3600"},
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

// TestTermsPage reads the built-in terms without signing in.
func TestTermsPage(t *testing.T) {
	fx := newACMEFixture(t)
	c := &http.Client{Transport: fx.ts.Client().Transport}
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		req, _ := http.NewRequest(method, fx.ts.URL+"/tos", nil)
		r, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if r.StatusCode != http.StatusOK || r.Request.URL.Path != "/tos" {
			t.Errorf("%s: %d at %s", method, r.StatusCode, r.Request.URL)
		}
		if method == http.MethodGet {
			fx.wants("terms", string(b), "Terms of service", "No warranty", "Liability", "The operator")
			if strings.Contains(string(b), "logout") {
				t.Error("shows the menu of a signed-in user")
			}
		}
	}
}

// account and order return the newest ones of the connector.
func (fx *acmeFixture) account() *db.ACMEAccount {
	fx.t.Helper()
	c, _ := fx.connector()
	l, err := fx.bg.Get("dev").Handle.DB.ACME().Accounts(context.Background(), c.ID)
	if err != nil || len(l) == 0 {
		fx.t.Fatalf("%d accounts, %v", len(l), err)
	}
	return l[0]
}

func (fx *acmeFixture) order() *db.ACMEOrder {
	fx.t.Helper()
	c, _ := fx.connector()
	l, err := fx.bg.Get("dev").Handle.DB.ACME().Orders(context.Background(), db.ACMEOrderFilter{ConnectorID: c.ID, Limit: 1})
	if err != nil || len(l) == 0 {
		fx.t.Fatalf("%d orders, %v", len(l), err)
	}
	return l[0]
}

func (fx *acmeFixture) wants(what, page string, want ...string) {
	fx.t.Helper()
	for _, w := range want {
		if !strings.Contains(page, w) {
			fx.t.Errorf("%s lacks %q", what, w)
		}
	}
}

// follow posts a form and returns the page it leads to.
func (fx *acmeFixture) follow(path string, v url.Values) string {
	fx.t.Helper()
	r, b := fx.post(path, v)
	if r.StatusCode != http.StatusSeeOther {
		fx.t.Fatalf("POST %s: %d %s", path, r.StatusCode, b)
	}
	return fx.get(r.Header.Get("Location"))
}

func TestACMEPages(t *testing.T) {
	ctx := context.Background()
	fx := newACMEFixture(t)
	page := fx.create(url.Values{"a.eab": {"1"}})
	fx.wants("accounts", fx.get(page+"/accounts"), "No client has registered")
	fx.wants("orders", fx.get(page+"/orders"), "No orders.")

	// A binding key, shown once.
	if r, b := fx.post(page+"/eab", url.Values{"keyname": {" "}}); r.StatusCode != http.StatusBadRequest || !strings.Contains(b, "Enter a name") {
		t.Errorf("key without a name: %d", r.StatusCode)
	}
	r, b := fx.post(page+"/eab", url.Values{"keyname": {"nas <1>"}, "accounts": {"1"}})
	m := passwordRE.FindStringSubmatch(strings.ReplaceAll(b, ` id="eab-secret"`, ""))
	c, _ := fx.connector()
	keys, _ := fx.bg.Get("dev").Handle.DB.ACME().EABKeys(ctx, c.ID)
	if r.StatusCode != http.StatusOK || m == nil || len(keys) != 1 || keys[0].Name != "nas <1>" {
		t.Fatalf("create key: %d, %d keys", r.StatusCode, len(keys))
	}
	fx.wants("new key", b, keys[0].UUID, "--eab-hmac-key "+m[1], "nas &lt;1&gt;", "Active", "0 of 1")
	if strings.Contains(fx.get(page+"/eab"), m[1]) {
		t.Error("the key is shown again")
	}

	// A client registers with it and starts an order.
	secret, err := base64.RawURLEncoding.DecodeString(m[1])
	if err != nil {
		t.Fatal(err)
	}
	cl := fx.client()
	if _, err := cl.Register(ctx, &acmeclient.Account{Contact: []string{"mailto:nas@example.com"},
		ExternalAccountBinding: &acmeclient.ExternalAccountBinding{KID: keys[0].UUID, Key: secret}}, acmeclient.AcceptTOS); err != nil {
		t.Fatal(err)
	}
	a := fx.account()
	o, err := cl.AuthorizeOrder(ctx, acmeclient.DomainIDs("nas.internal", "*.nas.internal"))
	if err != nil {
		t.Fatal(err)
	}
	account, order := page+"/accounts/"+a.UUID, page+"/orders/"+fx.order().UUID
	fx.wants("accounts", fx.get(page+"/accounts"), "nas@example.com", "nas &lt;1&gt;", account, page+"/orders?account="+a.UUID)
	fx.wants("account", fx.get(account), a.Thumbprint, "<dd>ECDSA P-256</dd>", "nas.internal &#43;1", order)
	fx.wants("orders", fx.get(page+"/orders"), "nas.internal &#43;1", order, "Pending")
	fx.wants("connector", fx.get(page), page+"/accounts", page+"/orders", page+"/eab")
	fx.wants("eab", fx.get(page+"/eab"), "1 of 1", "Used", page+"/eab/"+keys[0].UUID)
	fx.wants("eab key", fx.get(page+"/eab/"+keys[0].UUID), account)
	z, err := cl.GetAuthorization(ctx, o.AuthzURLs[0])
	if err != nil {
		t.Fatal(err)
	}
	view := fx.get(order)
	for _, ch := range z.Challenges {
		fx.wants("order", view, ch.Token)
		switch ch.Type {
		case "http-01":
			x, _ := cl.HTTP01ChallengeResponse(ch.Token)
			fx.wants("order", view, x, "http://nas.internal"+cl.HTTP01ChallengePath(ch.Token))
		case "dns-01":
			x, _ := cl.DNS01ChallengeRecord(ch.Token)
			fx.wants("order", view, x, "_acme-challenge.nas.internal TXT")
		}
	}
	fx.wants("order", view, "*.nas.internal", "wildcard", "dlg-accept", "dlg-reject", "dlg-delete")

	// Filters.
	for q, want := range map[string]bool{"": true, "?status=pending": true, "?status=valid": false, "?account=" + a.UUID: true,
		"?account=" + a.UUID + "&status=ready": false} {
		if got := strings.Contains(fx.get(page+"/orders"+q), order); got != want {
			t.Errorf("orders%s: listed %v, want %v", q, got, want)
		}
	}

	// Accepted by hand, from the row's menu: back to the list.
	fx.wants("row menu", fx.get(order+"/menu?back="+url.QueryEscape(page+"/orders?status=pending")), "data-rowmenu-items", "row-accept", `name="back"`)
	r, _ = fx.post(order+"/accept", url.Values{"back": {page + "/orders?status=pending"}})
	if l := r.Header.Get("Location"); l != page+"/orders?notice=accepted&status=pending" {
		t.Errorf("accept leads to %q", l)
	}
	fx.wants("accepted order", fx.get(order), "Accepted by hand", "Ready")
	fx.wants("accepted twice", fx.follow(order+"/accept", url.Values{}), "the state has changed")
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{"nas.internal", "*.nas.internal"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := cl.CreateOrderCert(ctx, o.FinalizeURL, der, true); err != nil {
		t.Fatal(err)
	}
	stored := fx.order()
	fx.wants("finished order", fx.get(order), "/db/dev/item/"+strconv.FormatInt(stored.CertID, 10), stored.Serial)
	fx.wants("connector", between(fx.get(page), `<a class="stat" href="`+page+`/orders"`, "</a>"), `<span class="num">1</span>`)
	if strings.Contains(fx.get(order), "dlg-reject") {
		t.Error("a finished order can be rejected")
	}

	// Rejected and deleted.
	if _, err := cl.AuthorizeOrder(ctx, acmeclient.DomainIDs("b.internal")); err != nil {
		t.Fatal(err)
	}
	second := page + "/orders/" + fx.order().UUID
	fx.wants("rejected order", fx.follow(second+"/reject", url.Values{}), "rejected by the administrator", "Invalid")
	fx.wants("orders after deleting", fx.follow(second+"/delete", url.Values{}), "Order deleted.")

	// Disabled, enabled, deleted with its certificates revoked.
	fx.wants("disabled account", fx.follow(account+"/disable", url.Values{}), "Account disabled.", "Enable account")
	if _, err := cl.AuthorizeOrder(ctx, acmeclient.DomainIDs("c.internal")); err == nil {
		t.Error("a disabled account starts an order")
	}
	fx.wants("enabled account", fx.follow(account+"/enable", url.Values{}), "Account enabled.", "Disable account")
	fx.wants("delete dialog", fx.get(account+"?dialog=delete"), `id="dlg-delete" aria-labelledby="dlg-delete-h" open`)
	fx.wants("accounts after deleting", fx.follow(account+"/delete", url.Values{"revoke": {"1"}}), "certificates revoked: 1.")
	snap, _ := fx.bg.Get("dev").Handle.Snapshot(ctx)
	if len(snap.Revocations) != 1 || certByID(snap, stored.CertID) == nil {
		t.Errorf("%d revocations, or the certificate is gone", len(snap.Revocations))
	}
	fx.wants("audit log", fx.get("/db/dev/audit"), "ACME order accepted by hand", "ACME account deleted", "Certificate issued over ACME")
	fx.wants("deleted key", fx.follow(page+"/eab/"+keys[0].UUID+"/delete", url.Values{}), "Binding key deleted.", "No binding keys yet")

	// What does not exist, or belongs to something else.
	for _, p := range []string{account, order, order + "/menu", page + "/orders?account=x", "/db/dev/connectors/999/accounts"} {
		r, err := fx.c.Get(fx.ts.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		if r.Body.Close(); r.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s: %d", p, r.StatusCode)
		}
	}
	if r, err := fx.c.PostForm(fx.ts.URL+page+"/eab", url.Values{"keyname": {"x"}}); err != nil || r.StatusCode != http.StatusForbidden {
		t.Errorf("POST without a CSRF token: %v %v", r.StatusCode, err)
	}
}

// TestACMEProofPages shows names proven in advance on the account's page
// and on the page of an order that uses one.
func TestACMEProofPages(t *testing.T) {
	ctx := context.Background()
	fx := newACMEFixture(t)
	page := fx.create(nil)
	cl := fx.client()
	if _, err := cl.Register(ctx, &acmeclient.Account{Contact: []string{"mailto:nas@example.com"}}, acmeclient.AcceptTOS); err != nil {
		t.Fatal(err)
	}
	a := fx.account()
	account := page + "/accounts/" + a.UUID
	fx.wants("account", fx.get(account), "has proven no names in advance")
	z, err := cl.Authorize(ctx, "nas.internal")
	if err != nil {
		t.Fatal(err)
	}
	h := fx.bg.Get("dev").Handle
	l, err := h.DB.ACME().PreAuthorizations(ctx, a.ID, 10)
	if err != nil || len(l) != 1 {
		t.Fatalf("%d authorizations, %v", len(l), err)
	}
	proof := l[0]
	fx.wants("account", fx.get(account), "nas.internal", "Pending", z.Challenges[0].Token, "dlg-proof-"+strconv.FormatInt(proof.ID, 10))

	c := proof.Challenges[1]
	if ok, err := h.StartACMEChallenge(ctx, c.ID); err != nil || !ok {
		t.Fatalf("start: %v %v", ok, err)
	}
	c.Status, c.Validated = db.ACMEValid, time.Now()
	for range db.MaxACMETries {
		c.Tries = append(c.Tries, db.ACMETry{At: time.Now(), Result: "no such record"})
	}
	if err := h.RecordACMETry(ctx, proof, c); err != nil {
		t.Fatal(err)
	}
	fx.wants("account", fx.get(account), "Valid", "The latest 50 checks", "no such record", "Proven by")
	if _, err := cl.AuthorizeOrder(ctx, acmeclient.DomainIDs("nas.internal")); err != nil {
		t.Fatal(err)
	}
	order := page + "/orders/" + fx.order().UUID
	fx.wants("order", fx.get(order), "Ready", "Proven before the order", account+"#proofs")
	// Each challenge folds: the proven one starts open, the unused ones folded.
	for _, c := range proof.Challenges {
		tag := `<details class="acmechall" data-keepopen="chall-` + strconv.FormatInt(c.ID, 10) + `"`
		if c.Status == db.ACMEValid {
			tag += " open"
		}
		fx.wants("challenge "+c.Type, fx.get(order), tag+">")
	}

	action := account + "/authorizations/" + proof.UUID + "/deactivate"
	if r, _ := fx.post(page+"/accounts/"+proof.UUID+"/authorizations/"+proof.UUID+"/deactivate", url.Values{}); r.StatusCode != http.StatusNotFound {
		t.Errorf("for an account that does not exist: %d", r.StatusCode)
	}
	fx.wants("deactivated", fx.follow(action, url.Values{}), "Pre-authorization deactivated.", "Deactivated")
	fx.wants("deactivated twice", fx.follow(action, url.Values{}), "the state has changed")
	fx.wants("order", fx.get(order), "Invalid", "the authorization for nas.internal was deactivated")
	fx.wants("audit log", fx.get("/db/dev/audit"), "ACME pre-authorization deactivated")
}

func TestACMEOrderPaging(t *testing.T) {
	ctx := context.Background()
	fx := newACMEFixture(t)
	page := fx.create(url.Values{"a.maxorders": {"0"}})
	if _, err := fx.client().Register(ctx, &acmeclient.Account{}, acmeclient.AcceptTOS); err != nil {
		t.Fatal(err)
	}
	a := fx.account()
	for i := range acmePageSize + 5 {
		n := db.ACMEName{Type: "dns", Value: "h" + strconv.Itoa(i) + ".internal"}
		if err := fx.bg.Get("dev").Handle.CreateACMEOrder(ctx, &db.ACMEOrder{ConnectorID: a.ConnectorID, AccountID: a.ID, Names: []db.ACMEName{n},
			Expires: time.Now().Add(time.Hour), Authorizations: []*db.ACMEAuthorization{{Name: n}}}, 0); err != nil {
			t.Fatal(err)
		}
	}
	first := fx.get(page + "/orders?status=pending")
	m := regexp.MustCompile(`href="(\?before=[^"]+)"`).FindStringSubmatch(first)
	if m == nil || !strings.Contains(first, ">h104.internal<") || strings.Contains(first, ">h4.internal<") {
		t.Fatal("first page")
	}
	second := fx.get(page + "/orders" + html.UnescapeString(m[1]))
	if !strings.Contains(second, ">h4.internal<") || !strings.Contains(second, ">h0.internal<") || strings.Contains(second, ">h5.internal<") || strings.Contains(second, `href="?before=`) {
		t.Error("second page")
	}
}

// TestACMEDNS: the names of the CA and the CAA check in the form, the
// record made on an account's page, and what an order's page shows.
func TestACMEDNS(t *testing.T) {
	ctx := t.Context()
	fx := newACMEFixture(t)
	d := acmetest.NewDNS(t)
	base := url.Values{"a.systemdns": {""}, "a.dns": {d.Addr}}
	refused := func(want string, change url.Values) {
		t.Helper()
		v := maps.Clone(base)
		maps.Copy(v, change)
		const create = "/db/dev/connectors/new/acme"
		form := formValues(t, fx.get(create), "connector")
		maps.Copy(form, url.Values{"c.name": {"Web servers"}, "c.label": {"web"}, "p.0.ca": {strconv.FormatInt(fx.caID, 10)}, "action": {"save"}})
		maps.Copy(form, v)
		if r, b := fx.post(create, form); r.StatusCode == http.StatusSeeOther || !strings.Contains(b, want) {
			t.Errorf("%v: no %q", change, want)
		}
	}
	refused("need a name of this CA", url.Values{"a.caa": {"1"}})
	refused("need a name of this CA", url.Values{"a.ch.dns-persist-01": {"1"}})
	refused("is not a host name", url.Values{"a.caa": {"1"}, "a.names": {"ca_x"}})
	v := maps.Clone(base)
	maps.Copy(v, url.Values{"a.caa": {"1"}, "a.ch.dns-persist-01": {"1"}, "a.names": {"CA.Internal., old.internal, ca.internal"}})
	home := fx.create(v)
	_, cfg := fx.connector()
	if !cfg.CAA || !slices.Equal(cfg.Names, []string{"ca.internal", "old.internal"}) || !slices.Contains(cfg.Challenges, acme.DNSPersist01) {
		t.Fatalf("%+v", cfg)
	}
	fx.wants("form", fx.get(home+"/edit"), `name="a.names" value="ca.internal, old.internal"`, `name="a.caa" value="1" checked`,
		`name="a.ch.dns-persist-01" value="1" checked`, "dns-persist-01 (draft)")
	fx.wants("connector", fx.get(home), `example.org. IN CAA 0 issue &#34;ca.internal&#34;`, "Checked: domains with CAA")

	cl := fx.client()
	if _, err := cl.Register(ctx, &acmeclient.Account{}, acmeclient.AcceptTOS); err != nil {
		t.Fatal(err)
	}
	c, _ := fx.connector()
	accounts, err := fx.bg.Get("dev").Handle.DB.ACME().Accounts(ctx, c.ID)
	if err != nil || len(accounts) != 1 {
		t.Fatal(accounts, err)
	}
	account := home + "/accounts/" + accounts[0].UUID
	page := fx.get(account)
	fx.wants("account", page, `id="persist"`, "/acct/"+accounts[0].UUID)
	if strings.Contains(page, "persist-value") {
		t.Error("a record without a name")
	}
	record := func(query string) (host, value string) {
		t.Helper()
		b := fx.get(account + "?" + query)
		get := func(id string) string {
			_, s, _ := strings.Cut(b, `id="`+id+`">`)
			s, _, _ = strings.Cut(s, "<")
			return html.UnescapeString(s)
		}
		if line := get("persist-line"); line != acme.ZoneLine(get("persist-host"), get("persist-value")) {
			t.Errorf("line %q", line)
		}
		return get("persist-host"), get("persist-value")
	}
	for query, want := range map[string]string{"record=a_b": "not a host name", "record=nas.internal&until=2020-01-01": "from today on",
		"record=nas.internal&until=x": "from today on"} {
		if b := fx.get(account + "?" + query); !strings.Contains(b, want) || strings.Contains(b, "persist-value") {
			t.Errorf("%s: no %q", query, want)
		}
	}
	if host, value := record("record=*.Lab.internal&until=" + time.Now().UTC().Format(time.DateOnly)); host != "_validation-persist.lab.internal" ||
		!strings.Contains(value, "; policy=wildcard; persistUntil=") {
		t.Errorf("%q %q", host, value)
	}
	if host, value := record("record=10.0.0.1&wildcard=1"); host != "_ip-validation-persist.1.0.0.10.in-addr.arpa" || strings.Contains(value, "policy") {
		t.Errorf("%q %q", host, value)
	}

	// The record works: the order is ready at once.
	d.TXT(record("record=nas.internal"))
	d.CAA("nas.internal", 0, "issue", "other.example")
	o, err := cl.AuthorizeOrder(ctx, acmeclient.DomainIDs("nas.internal"))
	if err != nil || o.Status != acmeclient.StatusReady {
		t.Fatalf("%+v %v", o, err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{"nas.internal"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := cl.CreateOrderCert(ctx, o.FinalizeURL, csr, true); err == nil {
		t.Error("issued against the CAA record")
	}
	order := home + "/orders/" + fx.order().UUID
	fx.wants("order", fx.get(order), "<dt>CAA records</dt>", "do not allow this certificate", "refused by the CAA records of nas.internal",
		"_validation-persist.nas.internal TXT", "Proven by</dt><dd>dns-persist-01")
	d.CAA("nas.internal", 0, "issue", "ca.internal")
	if _, _, err := cl.CreateOrderCert(ctx, o.FinalizeURL, csr, true); err != nil {
		t.Error(err)
	}
	fx.wants("order", fx.get(order), "<dt>CAA records</dt><dd>Allowed", "allowed by the CAA records of nas.internal")

	if err := fx.bg.Get("dev").Handle.DisableACMEAccount(ctx, c, accounts[0]); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(fx.get(account), `id="persist"`) {
		t.Error("a disabled account gets a record")
	}
}
