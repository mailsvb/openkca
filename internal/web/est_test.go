package web

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"html"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/mailsvb/openkca/internal/auth"
	"github.com/mailsvb/openkca/internal/background"
	"github.com/mailsvb/openkca/internal/codec"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/est"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/store"
	"github.com/mailsvb/openkca/internal/vault"
)

var passwordRE = regexp.MustCompile(`<code class="mono">([^<]+)</code>`)

// estFixture is a server whose database "dev" is open in the background
// with a root CA.
type estFixture struct {
	ts    *httptest.Server
	srv   *Server
	bg    *background.Holder
	caID  int64
	label string
}

func newESTFixture(t *testing.T, opts ...func(*Config)) *estFixture {
	t.Helper()
	ctx := context.Background()
	fx := &estFixture{label: "devices"}
	pw := []byte("password1")
	ts, srv := newTestServer(t, append([]func(*Config){func(cfg *Config) {
		if err := cfg.Store.Create(ctx, "dev", pw, vault.Default); err != nil {
			t.Fatal(err)
		}
		bg, err := background.Open(ctx, cfg.Store, []string{"dev"}, background.Secrets(map[string][]byte{"dev": pw}))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(bg.Close)
		d := bg.Get("dev")
		root := store.IssueParams{Name: "Device CA", Subject: []pki.DNAttr{{Name: "CN", Value: "Device CA"}},
			NewKey: &pki.KeySpec{Type: "EC", Curve: "P-256"}, NotBefore: time.Now().Add(-time.Hour),
			NotAfter: time.Now().AddDate(2, 0, 0), Hash: "sha256",
			Ext: pki.ExtSpec{CA: 1, BCCritical: true, SubKey: true, AuthKey: true, KeyUse: 1<<5 | 1<<6, KUCritical: true}}
		if fx.caID, err = d.Handle.Issue(ctx, root, d.Keyring()); err != nil {
			t.Fatal(err)
		}
		cfg.Background, fx.bg = bg, bg
	}}, opts...)...)
	fx.ts, fx.srv = ts, srv
	return fx
}

func newCSR(t *testing.T, spec pki.KeySpec, cn string, dns ...string) ([]byte, crypto.Signer) {
	t.Helper()
	key, err := pki.GenerateKey(spec)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.CertificateRequest{DNSNames: dns}
	tmpl.Subject.CommonName = cn
	der, err := x509.CreateCertificateRequest(nil, tmpl, key)
	if err != nil {
		t.Fatal(err)
	}
	return der, key
}

func estPost(t *testing.T, c *http.Client, u, user, pass string, csr []byte) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, u, strings.NewReader(base64.StdEncoding.EncodeToString(csr)))
	req.Header.Set("Content-Type", "application/pkcs10")
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	r, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func p7Certs(t *testing.T, b64 string) []*x509.Certificate {
	t.Helper()
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(b64), ""))
	if err != nil {
		t.Fatal(err)
	}
	ders, _, err := codec.ParsePKCS7(der)
	if err != nil {
		t.Fatal(err)
	}
	var out []*x509.Certificate
	for _, d := range ders {
		c, err := x509.ParseCertificate(d)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
	return out
}

// createConnector sets up an EST connector through the web form and
// returns its generated password.
func (fx *estFixture) createConnector(t *testing.T, extra url.Values) string {
	t.Helper()
	c := client(t, fx.ts)
	csrf := login(t, fx.ts, c)
	post := func(path string, v url.Values) *http.Response {
		t.Helper()
		v.Set("csrf", csrf)
		r, err := c.PostForm(fx.ts.URL+path, v)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := post("/db/dev/login", url.Values{"password": {"password1"}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("db login %d", r.StatusCode)
	}
	r, _ := c.Get(fx.ts.URL + "/db/dev/connectors/new/est")
	if b := body(t, r); r.StatusCode != http.StatusOK || !strings.Contains(b, "Device CA") {
		t.Fatalf("new connector page %d", r.StatusCode)
	}
	v := url.Values{"c.name": {"Devices"}, "c.label": {fx.label}, "c.enabled": {"1"}, "c.ca": {strconv.FormatInt(fx.caID, 10)},
		"c.user": {"est"}, "c.ec.P-256": {"1"}, "c.minhash": {"SHA-256"},
		"c.rattr.0": {"CN"}, "c.rmode.0": {"required"}, "c.rpattern.0": {`[a-z0-9.-]+\.example\.com`},
		"c.dns": {"1"}, "c.dnspat": {"*.example.com"}, "sancopycn": {"1"}, "c.max": {"5"},
		"validn": {"90"}, "validunit": {"d"}, "ca": {"2"}, "ku.0": {"1"}, "eku.clientAuth": {"1"}, "subkey": {"1"}, "authkey": {"1"},
		"action": {"save"}}
	for k, vs := range extra {
		v[k] = vs
	}
	// The folded sections' summaries follow the form without saving it.
	v.Set("action", "summaries")
	v.Set("validn", "2")
	v.Set("validunit", "y")
	if b := body(t, post("/db/dev/connectors/new/est", v)); !strings.Contains(b, `"validity":"2 years"`) || !strings.Contains(b, "clientAuth") {
		t.Fatalf("connector summaries: %s", b)
	}
	v.Set("action", "save-generate")
	v.Set("validn", "90")
	v.Set("validunit", "d")
	r = post("/db/dev/connectors/new/est", v)
	b := body(t, r)
	m := passwordRE.FindStringSubmatch(b)
	if r.StatusCode != http.StatusOK || m == nil {
		e := regexp.MustCompile(`class="error"[^>]*>([^<]*)`).FindStringSubmatch(b)
		t.Fatalf("create connector: %d %v", r.StatusCode, e)
	}
	r, _ = c.Get(fx.ts.URL + "/db/dev/connectors")
	if b := body(t, r); !strings.Contains(b, "/.well-known/est/devices/") || strings.Contains(b, "Inactive") {
		t.Fatal("connector not listed as active")
	}
	return m[1]
}

func TestESTEnroll(t *testing.T) {
	fx := newESTFixture(t)
	pass := fx.createConnector(t, nil)
	base := fx.ts.URL + "/.well-known/est/" + fx.label + "/"
	c := fx.ts.Client()

	// cacerts: the CA, without authentication.
	r, _ := c.Get(base + "cacerts")
	if b := body(t, r); r.StatusCode != http.StatusOK || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/pkcs7-mime") {
		t.Fatalf("cacerts %d %s", r.StatusCode, b)
	} else if certs := p7Certs(t, b); len(certs) != 1 || certs[0].Subject.CommonName != "Device CA" {
		t.Fatalf("cacerts: %v", certs)
	}
	r, _ = c.Get(base + "csrattrs")
	if body(t, r); r.StatusCode != http.StatusOK {
		t.Fatalf("csrattrs %d", r.StatusCode)
	}

	// Enrollment needs the password.
	csr, key := newCSR(t, pki.KeySpec{Type: "EC", Curve: "P-256"}, "dev1.example.com")
	if r := estPost(t, c, base+"simpleenroll", "", "", csr); r.StatusCode != http.StatusUnauthorized || r.Header.Get("WWW-Authenticate") == "" {
		t.Fatalf("no auth: %d", r.StatusCode)
	}
	r = estPost(t, c, base+"simpleenroll", "est", pass, csr)
	b := body(t, r)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("simpleenroll %d %s", r.StatusCode, b)
	}
	issued := p7Certs(t, b)[0]
	if issued.Subject.CommonName != "dev1.example.com" || len(issued.DNSNames) != 1 || issued.DNSNames[0] != "dev1.example.com" ||
		issued.IsCA || issued.NotAfter.After(time.Now().AddDate(0, 0, 91)) || len(issued.ExtKeyUsage) != 1 {
		t.Fatalf("issued %v %v %v %v", issued.Subject, issued.DNSNames, issued.NotAfter, issued.ExtKeyUsage)
	}
	snap, _ := fx.bg.Get("dev").Handle.Snapshot(context.Background())
	var stored *db.Cert
	for _, sc := range snap.Certs {
		if string(sc.DER) == string(issued.Raw) {
			stored = sc
		}
	}
	if stored == nil || stored.KeyID != 0 || stored.IssuerID != fx.caID || stored.ConnectorID == 0 {
		t.Fatalf("stored certificate %+v", stored)
	}

	// Policy: a curve the connector does not allow, a name outside the pattern.
	p521, _ := newCSR(t, pki.KeySpec{Type: "EC", Curve: "P-521"}, "dev2.example.com")
	if r := estPost(t, c, base+"simpleenroll", "est", pass, p521); r.StatusCode != http.StatusForbidden {
		t.Fatalf("P-521: %d", r.StatusCode)
	}
	other, _ := newCSR(t, pki.KeySpec{Type: "EC", Curve: "P-256"}, "dev2.example.org")
	if r := estPost(t, c, base+"simpleenroll", "est", pass, other); r.StatusCode != http.StatusForbidden {
		t.Fatalf("CN outside the pattern: %d", r.StatusCode)
	}
	if r := estPost(t, c, fx.ts.URL+"/.well-known/est/nothing/simpleenroll", "est", pass, csr); r.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown label: %d", r.StatusCode)
	}

	// Re-enrollment is off for this connector.
	if r := estPost(t, c, base+"simplereenroll", "", "", csr); r.StatusCode != http.StatusForbidden {
		t.Fatalf("reenroll while off: %d", r.StatusCode)
	}
	_ = key

	// Plain HTTP is refused, even with a forged X-Forwarded-Proto.
	plain := httptest.NewServer(fx.srv)
	defer plain.Close()
	req, _ := http.NewRequest(http.MethodGet, plain.URL+"/.well-known/est/"+fx.label+"/cacerts", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	if r, err := http.DefaultClient.Do(req); err != nil || r.StatusCode != http.StatusForbidden {
		t.Fatalf("plain HTTP: %v %v", r, err)
	}

	// Wrong passwords: refused, then rate limited.
	for range 5 {
		if r := estPost(t, c, base+"simpleenroll", "est", "wrong-password", csr); r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("wrong password: %d", r.StatusCode)
		}
	}
	if r := estPost(t, c, base+"simpleenroll", "est", pass, csr); r.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("after failures: %d", r.StatusCode)
	}

	// Every refusal is in the audit log.
	var rejected, enrolled int
	entries, _ := fx.bg.Get("dev").Handle.AuditLog(context.Background(), 0, 0, 1000)
	for _, e := range entries {
		switch e.Action {
		case "est.rejected":
			rejected++
		case "est.enroll":
			enrolled++
		}
	}
	if enrolled != 1 || rejected < 7 {
		t.Fatalf("audit: %d enrolled, %d rejected", enrolled, rejected)
	}
}

// A connector with an optional CN issues CSRs without one when the SANs
// carry the identity; the SAN extension is then critical.
func TestESTEnrollWithoutCN(t *testing.T) {
	fx := newESTFixture(t)
	pass := fx.createConnector(t, url.Values{"c.rmode.0": {"optional"}})
	base := fx.ts.URL + "/.well-known/est/" + fx.label + "/"
	c := fx.ts.Client()

	csr, _ := newCSR(t, pki.KeySpec{Type: "EC", Curve: "P-256"}, "", "dev3.example.com")
	r := estPost(t, c, base+"simpleenroll", "est", pass, csr)
	b := body(t, r)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("simpleenroll %d %s", r.StatusCode, b)
	}
	issued := p7Certs(t, b)[0]
	if len(issued.Subject.Names) != 0 || len(issued.DNSNames) != 1 || issued.DNSNames[0] != "dev3.example.com" {
		t.Fatalf("issued %v %v", issued.Subject, issued.DNSNames)
	}
	for _, e := range issued.Extensions {
		if e.Id.String() == "2.5.29.17" && !e.Critical {
			t.Fatal("SAN of an empty subject not critical")
		}
	}

	// Neither a subject nor SANs: nothing names the certificate.
	bare, _ := newCSR(t, pki.KeySpec{Type: "EC", Curve: "P-256"}, "")
	r = estPost(t, c, base+"simpleenroll", "est", pass, bare)
	if b := body(t, r); r.StatusCode != http.StatusForbidden || !strings.Contains(b, "the subject is empty") {
		t.Fatalf("no subject, no SANs: %d %s", r.StatusCode, b)
	}
}

// With "Copy SAN to empty Common Name" the first DNS name of a CSR without
// a CN becomes the CN.
func TestESTEnrollSANToCN(t *testing.T) {
	fx := newESTFixture(t)
	pass := fx.createConnector(t, url.Values{"c.rmode.0": {"optional"}, "c.rpattern.0": {""}, "c.sancn": {"1"}})
	csr, _ := newCSR(t, pki.KeySpec{Type: "EC", Curve: "P-256"}, "", "dev4.example.com", "dev5.example.com")
	r := estPost(t, fx.ts.Client(), fx.ts.URL+"/.well-known/est/"+fx.label+"/simpleenroll", "est", pass, csr)
	b := body(t, r)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("simpleenroll %d %s", r.StatusCode, b)
	}
	if issued := p7Certs(t, b)[0]; issued.Subject.CommonName != "dev4.example.com" || len(issued.DNSNames) != 2 {
		t.Fatalf("issued %v %v", issued.Subject, issued.DNSNames)
	}
}

func TestESTReenroll(t *testing.T) {
	fx := newESTFixture(t, func(cfg *Config) {
		cfg.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32"), netip.MustParsePrefix("::1/128")}
		cfg.ClientCertHeader = "X-SSL-Client-Cert"
	})
	pass := fx.createConnector(t, url.Values{"c.reenroll": {"1"}})
	path := "/.well-known/est/" + fx.label + "/"
	csr, key := newCSR(t, pki.KeySpec{Type: "EC", Curve: "P-256"}, "dev1.example.com")
	r := estPost(t, fx.ts.Client(), fx.ts.URL+path+"simpleenroll", "est", pass, csr)
	b := body(t, r)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("simpleenroll %d %s", r.StatusCode, b)
	}
	current := p7Certs(t, b)[0]

	// On an EST listener that asks for client certificates.
	ests := httptest.NewUnstartedServer(fx.srv.ESTHandler())
	ests.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	ests.StartTLS()
	defer ests.Close()
	tr := ests.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.Certificates = []tls.Certificate{{Certificate: [][]byte{current.Raw}, PrivateKey: key}}
	withCert := &http.Client{Transport: tr}
	renew, _ := newCSR(t, pki.KeySpec{Type: "EC", Curve: "P-256"}, "dev1.example.com")
	r = estPost(t, withCert, ests.URL+path+"simplereenroll", "", "", renew)
	if b := body(t, r); r.StatusCode != http.StatusOK {
		t.Fatalf("simplereenroll %d %s", r.StatusCode, b)
	}
	// The subject must stay.
	renamed, _ := newCSR(t, pki.KeySpec{Type: "EC", Curve: "P-256"}, "dev9.example.com")
	if r := estPost(t, withCert, ests.URL+path+"simplereenroll", "", "", renamed); r.StatusCode != http.StatusForbidden {
		t.Fatalf("reenroll with another subject: %d", r.StatusCode)
	}
	// Without a certificate there is nothing to renew; the EST listener
	// serves nothing else.
	if r := estPost(t, ests.Client(), ests.URL+path+"simplereenroll", "", "", renew); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("reenroll without a certificate: %d", r.StatusCode)
	}
	if r, _ := ests.Client().Get(ests.URL + "/login"); r.StatusCode != http.StatusNotFound {
		t.Fatalf("EST listener serves the UI: %d", r.StatusCode)
	}

	// Behind a trusted TLS proxy that passes the certificate in a header.
	plain := httptest.NewServer(fx.srv)
	defer plain.Close()
	pemCert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: current.Raw}))
	req, _ := http.NewRequest(http.MethodPost, plain.URL+path+"simplereenroll", strings.NewReader(base64.StdEncoding.EncodeToString(renew)))
	req.Header.Set("Content-Type", "application/pkcs10")
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-SSL-Client-Cert", url.QueryEscape(pemCert))
	if r, err := http.DefaultClient.Do(req); err != nil || r.StatusCode != http.StatusOK {
		t.Fatalf("reenroll through the proxy: %v %v", r.StatusCode, err)
	}
}

// The connector list searches and filters by type; the connector page's
// delete dialog asks for the label.
func TestConnectorListAndDelete(t *testing.T) {
	fx := newESTFixture(t)
	fx.createConnector(t, nil)
	c := client(t, fx.ts)
	csrf := login(t, fx.ts, c)
	post := func(path string, v url.Values) *http.Response {
		t.Helper()
		v.Set("csrf", csrf)
		r, err := c.PostForm(fx.ts.URL+path, v)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	get := func(path string) string {
		t.Helper()
		r, err := c.Get(fx.ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		b := body(t, r)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", path, r.StatusCode)
		}
		if m := regexp.MustCompile(`\[[a-z]+\.[a-z_.]+\]`).FindString(b); m != "" {
			t.Fatalf("%s: untranslated key %s", path, m)
		}
		return b
	}
	post("/db/dev/login", url.Values{"password": {"password1"}})
	for q, want := range map[string]bool{"?q=devi": true, "?q=device+ca": true, "?q=zzz": false,
		"?f=1&type=est": true, "?f=1": false} {
		if b := get("/db/dev/connectors" + q); strings.Contains(b, ">Devices<") != want {
			t.Errorf("list %s: listed %v", q, !want)
		}
	}
	if b := get("/db/dev/connectors?f=1"); !strings.Contains(b, "icon-only active") {
		t.Error("filter not marked")
	}
	b := get("/db/dev/connectors")
	m := regexp.MustCompile(`/db/dev/connectors/(\d+)"`).FindStringSubmatch(b)
	if m == nil {
		t.Fatal("no connector link")
	}
	page := "/db/dev/connectors/" + m[1]
	b = get(page)
	if !strings.Contains(b, `class="back-button" href="/db/dev/connectors"`) || !strings.Contains(b, `data-open-dialog="dlg-delete"`) ||
		strings.Contains(b, `id="dlg-delete" aria-labelledby="dlg-delete-h" open`) {
		t.Fatal("connector page head or menu")
	}
	r := post(page+"/delete", url.Values{"confirm": {"wrong"}})
	if loc := r.Header.Get("Location"); loc != page+"?dialog=delete&error=connector.err.confirm" {
		t.Fatalf("wrong label: %s", loc)
	}
	b = get(page + "?dialog=delete&error=connector.err.confirm")
	if !strings.Contains(b, `id="dlg-delete" aria-labelledby="dlg-delete-h" open`) || !strings.Contains(b, "Type the connector&#39;s label") {
		t.Fatal("delete dialog not open with its error")
	}
	r = post(page+"/delete", url.Values{"confirm": {fx.label}})
	if loc := r.Header.Get("Location"); loc != "/db/dev/connectors" {
		t.Fatalf("delete: %s", loc)
	}
	if b := get("/db/dev/connectors"); strings.Contains(b, ">Devices<") {
		t.Fatal("connector still listed")
	}
}

// TestConnectorFormRows covers the connector form's subject rules (one row
// switched off with a + after the rules; empty rows not stored), the names
// added to every certificate as SAN rows with the copy switches, and the
// section help.
func TestConnectorFormRows(t *testing.T) {
	fx := newESTFixture(t)
	c := client(t, fx.ts)
	csrf := login(t, fx.ts, c)
	post := func(path string, v url.Values) string {
		t.Helper()
		v.Set("csrf", csrf)
		r, err := c.PostForm(fx.ts.URL+path, v)
		if err != nil {
			t.Fatal(err)
		}
		return html.UnescapeString(body(t, r))
	}
	get := func(path string) string {
		t.Helper()
		r, err := c.Get(fx.ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		b := body(t, r)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", path, r.StatusCode)
		}
		if m := regexp.MustCompile(`\[[a-z]+\.[a-z_.]+\]`).FindString(b); m != "" {
			t.Fatalf("%s: untranslated key %s", path, m)
		}
		return html.UnescapeString(b)
	}
	post("/db/dev/login", url.Values{"password": {"password1"}})
	ruleOff := regexp.MustCompile(`(?s)<tr class="rule-off">.*?name="c\.rattr\.(\d+)"[^>]*disabled`)
	// ruleAttr reports whether the attribute select of rule i has v chosen
	// ("" for none).
	ruleAttr := func(b string, i int, v string) bool {
		m := regexp.MustCompile(`(?s)<select name="c\.rattr\.` + strconv.Itoa(i) + `"[^>]*>(.*?)</select>`).FindStringSubmatch(b)
		if m == nil {
			return false
		}
		if v == "" {
			return !strings.Contains(m[1], " selected")
		}
		return strings.Contains(m[1], `<option value="`+v+`" selected>`)
	}

	// A new connector: the CN rule, then one row switched off.
	b := get("/db/dev/connectors/new/est")
	if !ruleAttr(b, 0, "CN") || ruleOff.FindStringSubmatch(b) == nil ||
		ruleOff.FindStringSubmatch(b)[1] != "1" || strings.Contains(b, `name="c.rattr.2"`) {
		t.Error("a new connector does not show the CN rule and one row to add")
	}
	for _, id := range []string{"c-general", "c-auth", "c-keys", "c-subject", "c-san", "c-profile"} {
		if !strings.Contains(b, `data-open-dialog="help-`+id+`"`) || !strings.Contains(b, `id="help-`+id+`"`) {
			t.Errorf("no help overlay %s", id)
		}
	}
	if form := b[strings.Index(b, `<form method="post" action="/db/dev/connectors/new/est"`):]; strings.Contains(form[:strings.Index(form, "</form>")], `<p class="muted small">`) {
		t.Error("the connector form still shows help lines")
	}

	// Without JavaScript the + asks the server for one more row.
	b = post("/db/dev/connectors/new/est", url.Values{"action": {"addrule"}, "c.rattr.0": {"CN"}, "c.rmode.0": {"required"},
		"c.rattr.1": {""}, "c.rmode.1": {"optional"}})
	if m := ruleOff.FindStringSubmatch(b); m == nil || m[1] != "3" || !ruleAttr(b, 2, "") {
		t.Error("addrule does not add a row")
	}

	// An attribute the select does not list (an OID) is offered as it is.
	if b := post("/db/dev/connectors/new/est", url.Values{"action": {"addrule"}, "c.rattr.0": {"2.5.4.3"}, "c.rmode.0": {"optional"}}); !ruleAttr(b, 0, "2.5.4.3") {
		t.Error("an unlisted attribute is lost")
	}

	// Saved: rows without an attribute are left out; the fixed names and
	// the copy switches are kept.
	fx.createConnector(t, url.Values{"c.rattr.1": {""}, "c.rmode.1": {"optional"},
		"c.rattr.2": {"emailAddress"}, "c.rmode.2": {"optional"},
		"c.email": {"1"}, "c.emaildom": {"example.com"}, "sancopyemail": {"1"},
		"san.0.type": {"DNS"}, "san.0.val": {"static.example.net"}, "san.1.type": {"DNS"}, "san.1.val": {""}})
	id := regexp.MustCompile(`/db/dev/connectors/(\d+)"`).FindStringSubmatch(get("/db/dev/connectors"))
	if id == nil {
		t.Fatal("connector not listed")
	}
	b = get("/db/dev/connectors/" + id[1] + "/edit")
	if !strings.Contains(b, `<a class="back-button" href="/db/dev/connectors/`+id[1]+`" aria-label="Back to the connector"`) {
		t.Error("the edit form has no back arrow to its connector")
	}
	if !ruleAttr(b, 0, "CN") || !ruleAttr(b, 1, "emailAddress") {
		t.Error("the stored rules are not shown in order")
	}
	if m := ruleOff.FindStringSubmatch(b); m == nil || m[1] != "2" || strings.Contains(b, `name="c.rattr.3"`) {
		t.Error("the edit form does not end with one row to add")
	}
	if !strings.Contains(b, `name="san.0.val" value="static.example.net"`) || strings.Contains(b, `name="san.1.val" value="static`) {
		t.Error("the names added to every certificate are not shown as rows")
	}
	for _, sw := range []string{"sancopycn", "sancopyemail"} {
		if !regexp.MustCompile(`name="` + sw + `" value="1" checked`).MatchString(b) {
			t.Errorf("switch %s not kept", sw)
		}
	}
}

var (
	formTagRE   = regexp.MustCompile(`(?s)<(input|select|textarea)\b([^>]*)>`)
	attrRE      = regexp.MustCompile(`([a-z.-]+)(?:="([^"]*)")?`)
	selectEndRE = regexp.MustCompile(`(?s)^(.*?)</select>`)
	optionRE    = regexp.MustCompile(`<option value="([^"]*)"([^>]*)>`)
)

// formValues is what a browser sends for the form with the given id: its
// enabled inputs (checked boxes only), selects and textareas, hidden ones
// included.
func formValues(t *testing.T, page, id string) url.Values {
	t.Helper()
	i := strings.Index(page, `id="`+id+`"`)
	if i < 0 {
		t.Fatalf("no form %s", id)
	}
	form := page[i:]
	form = form[:strings.Index(form, "</form>")]
	v := url.Values{}
	for _, m := range formTagRE.FindAllStringSubmatchIndex(form, -1) {
		tag, attrs := form[m[2]:m[3]], map[string]string{}
		for _, a := range attrRE.FindAllStringSubmatch(form[m[4]:m[5]], -1) {
			attrs[a[1]] = html.UnescapeString(a[2])
		}
		name, has := attrs["name"]
		if _, off := attrs["disabled"]; !has || off {
			continue
		}
		switch tag {
		case "input":
			typ := attrs["type"]
			if typ == "submit" || typ == "button" {
				continue
			}
			if _, on := attrs["checked"]; (typ == "checkbox" || typ == "radio") && !on {
				continue
			}
			v.Add(name, attrs["value"])
		case "select":
			opts := optionRE.FindAllStringSubmatch(selectEndRE.FindStringSubmatch(form[m[1]:])[1], -1)
			val := ""
			for j, o := range opts {
				if j == 0 || strings.Contains(o[2], "selected") {
					val = html.UnescapeString(o[1])
				}
			}
			v.Add(name, val)
		case "textarea":
			end := strings.Index(form[m[1]:], "</textarea>")
			v.Add(name, html.UnescapeString(form[m[1]:m[1]+end]))
		}
	}
	return v
}

// TestConnectorFormExpertAndPreset covers a new connector's defaults, the
// expert switch (typed input and folded sections kept; validity,
// extensions and more post-quantum keys only in expert mode), the purpose
// kept with the connector until its properties change, and a label left
// empty.
func TestConnectorFormExpertAndPreset(t *testing.T) {
	fx := newESTFixture(t)
	c := client(t, fx.ts)
	csrf := login(t, fx.ts, c)
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	post := func(path string, v url.Values) (*http.Response, string) {
		t.Helper()
		v.Set("csrf", csrf)
		r, err := c.PostForm(fx.ts.URL+path, v)
		if err != nil {
			t.Fatal(err)
		}
		return r, body(t, r)
	}
	get := func(path string) string {
		t.Helper()
		r, err := c.Get(fx.ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		return body(t, r)
	}
	stored := func() (*db.Connector, est.Config) {
		t.Helper()
		snap, err := fx.bg.Get("dev").Handle.Snapshot(context.Background())
		if err != nil || len(snap.Connectors) != 1 {
			t.Fatalf("connectors: %v %d", err, len(snap.Connectors))
		}
		cfg, err := est.Parse([]byte(snap.Connectors[0].Config))
		if err != nil {
			t.Fatal(err)
		}
		return snap.Connectors[0], cfg
	}
	post("/db/dev/login", url.Values{"password": {"password1"}})
	hidden := func(page, marker string) bool {
		t.Helper()
		i := strings.Index(page, marker)
		if i < 0 {
			t.Fatalf("no %s", marker)
		}
		tag := page[i:]
		return strings.Contains(tag[:strings.Index(tag, ">")], " hidden")
	}

	// Defaults, without expert mode.
	page := get("/db/dev/connectors/new/est")
	v := formValues(t, page, "connector")
	for k, want := range map[string]string{"c.enabled": "1", "c.reenroll": "1", "c.rattr.0": "CN", "c.rmode.0": "optional",
		"c.dns": "1", "c.dnspat": "*.internal, *.local", "c.wild": "1", "c.ip": "1",
		"c.ipcidr": "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16", "sancopycn": "1", "c.sancn": "1"} {
		if got := v.Get(k); got != want {
			t.Errorf("default %s = %q, want %q", k, got, want)
		}
	}
	if !strings.Contains(page, `form="connector" formnovalidate data-inplace name="action" value="expert-on"`) {
		t.Error("the expert switch does not send the connector form")
	}
	if !hidden(page, `data-fold="validity"`) || !hidden(page, `data-fold="ext"`) || !hidden(page, "data-expert-keys") {
		t.Error("validity, extensions or more post-quantum keys shown without expert mode")
	}
	if strings.Contains(page, `<details class="card fold" data-fold="validity" open`) {
		t.Error("validity open on a fresh form without expert mode")
	}
	if n := strings.Count(page, "data-expert-keys hidden"); n != 4 {
		t.Errorf("%d of the SLH-DSA and composite labels and checks hidden without expert mode, want 4", n)
	}
	if strings.Contains(page, "(post-quantum") || !strings.Contains(page, "<span>ML-DSA</span>") {
		t.Error("the key types carry their description in the form, not only in the help")
	}
	if !strings.Contains(page, `<a class="back-button" href="/db/dev/connectors" aria-label="Back to the connectors"`) {
		t.Error("the new connector form has no back arrow to the connectors")
	}

	// Expert mode on: typed input stays, the sections show as they were.
	v.Set("c.name", "Typed name")
	v.Set("fold.validity", "1")
	v.Set("c.slhdsa.SLH-DSA-SHA2-128s", "1")
	v.Set("action", "expert-on")
	_, page = post("/db/dev/connectors/new/est", v)
	if !strings.Contains(page, `value="Typed name"`) || hidden(page, `data-fold="validity"`) || hidden(page, "data-expert-keys") ||
		!strings.Contains(page, `data-fold="validity" open`) || strings.Contains(page, `data-fold="ext" open`) ||
		!strings.Contains(page, `name="c.slhdsa.SLH-DSA-SHA2-128s" value="1" checked`) {
		t.Error("expert-on lost the form or the folded sections")
	}
	// ... and off again: hidden, but still open and sent.
	v = formValues(t, page, "connector")
	v.Set("action", "expert-off")
	_, page = post("/db/dev/connectors/new/est", v)
	if !strings.Contains(page, `value="Typed name"`) || !hidden(page, `data-fold="validity"`) ||
		!strings.Contains(page, `data-fold="validity" open`) || formValues(t, page, "connector").Get("c.slhdsa.SLH-DSA-SHA2-128s") != "1" {
		t.Error("expert-off lost the form or the folded sections")
	}

	// A purpose applied is kept with the connector; an empty label gets a UUID.
	v = formValues(t, page, "connector")
	v.Set("c.ca", strconv.FormatInt(fx.caID, 10))
	v.Set("template", "p:tls-server")
	v.Set("action", "apply")
	_, page = post("/db/dev/connectors/new/est", v)
	if !strings.Contains(page, `<option value="p:tls-server" selected>`) || !strings.Contains(page, `name="c.preset" value="p:tls-server"`) {
		t.Fatal("the applied purpose is not shown as chosen")
	}
	v = formValues(t, page, "connector")
	v.Set("c.label", "")
	v.Set("action", "save-generate")
	if r, b := post("/db/dev/connectors/new/est", v); r.StatusCode != http.StatusOK || passwordRE.FindStringSubmatch(b) == nil {
		t.Fatalf("save: %d", r.StatusCode)
	}
	conn, cfg := stored()
	if u, err := uuid.Parse(conn.Label); err != nil || u.Version() != 4 || u.String() != conn.Label {
		t.Errorf("label %q is not a UUID v4", conn.Label)
	}
	if cfg.Preset != "p:tls-server" || !slices.Equal(cfg.Profile.Ext.EKU, []string{"serverAuth"}) {
		t.Errorf("preset %q, EKU %v", cfg.Preset, cfg.Profile.Ext.EKU)
	}

	// Saved unchanged: the purpose stays; validity changed: it goes.
	edit := "/db/dev/connectors/" + strconv.FormatInt(conn.ID, 10) + "/edit"
	page = get(edit)
	if !strings.Contains(page, `<option value="p:tls-server" selected>`) {
		t.Error("the stored purpose is not shown as chosen")
	}
	v = formValues(t, page, "connector")
	v.Set("action", "save")
	if r, _ := post(edit, v); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("save unchanged: %d", r.StatusCode)
	}
	if _, cfg = stored(); cfg.Preset != "p:tls-server" {
		t.Errorf("unchanged save dropped the purpose: %q", cfg.Preset)
	}
	v.Set("validn", "7")
	if r, _ := post(edit, v); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("save changed: %d", r.StatusCode)
	}
	if _, cfg = stored(); cfg.Preset != "" {
		t.Errorf("changed validity kept the purpose %q", cfg.Preset)
	}
	if !strings.Contains(get(edit), `<option value="p:tls-server">`) {
		t.Error("the dropped purpose is still shown as chosen")
	}
}

// TestConnectorPasswordForm checks that the form keeps a typed password when
// it is shown again, and that a password is only generated after the user
// said yes.
func TestConnectorPasswordForm(t *testing.T) {
	fx := newESTFixture(t)
	c := client(t, fx.ts)
	csrf := login(t, fx.ts, c)
	post := func(path string, v url.Values) (*http.Response, string) {
		t.Helper()
		v.Set("csrf", csrf)
		r, err := c.PostForm(fx.ts.URL+path, v)
		if err != nil {
			t.Fatal(err)
		}
		return r, body(t, r)
	}
	get := func(path string) string {
		t.Helper()
		r, err := c.Get(fx.ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		return body(t, r)
	}
	connectors := func() []*db.Connector {
		t.Helper()
		snap, err := fx.bg.Get("dev").Handle.Snapshot(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return snap.Connectors
	}
	hash := func() string {
		t.Helper()
		l := connectors()
		if len(l) != 1 {
			t.Fatalf("%d connectors, want 1", len(l))
		}
		cfg, err := est.Parse([]byte(l[0].Config))
		if err != nil {
			t.Fatal(err)
		}
		return cfg.Auth.PassHash
	}
	const create, dialog = "/db/dev/connectors/new/est", `id="dlg-generate"`
	post("/db/dev/login", url.Values{"password": {"password1"}})

	// The typed password survives Apply, the expert switch, + and a refused save.
	typed := `typed "pass" & <word>`
	v := formValues(t, get(create), "connector")
	v.Set("c.ca", strconv.FormatInt(fx.caID, 10))
	v.Set("c.name", "Devices")
	v.Set("template", "p:tls-server")
	v.Set("c.password", typed)
	for _, action := range []string{"apply", "expert-on", "expert-off", "addrule"} {
		v.Set("action", action)
		_, page := post(create, v)
		if v = formValues(t, page, "connector"); v.Get("c.password") != typed {
			t.Errorf("%s: password %q", action, v.Get("c.password"))
		}
	}
	v.Set("action", "save")
	v.Set("c.name", "")
	r, page := post(create, v)
	if got := formValues(t, page, "connector").Get("c.password"); r.StatusCode != http.StatusBadRequest || got != typed {
		t.Errorf("refused save: %d, password %q", r.StatusCode, got)
	}

	// No password, another mistake: the mistake first, no question yet.
	v.Set("c.password", "")
	r, page = post(create, v)
	if r.StatusCode != http.StatusBadRequest || strings.Contains(page, dialog) {
		t.Errorf("save without name: %d, or the dialog is shown", r.StatusCode)
	}

	// No password: asked first, nothing stored, the form stays as it was.
	v.Set("c.name", "Devices")
	v.Set("c.label", "")
	r, page = post(create, v)
	if r.StatusCode != http.StatusOK || !strings.Contains(page, dialog) || len(connectors()) != 0 {
		t.Fatalf("save without password: %d, %d connectors, or no dialog", r.StatusCode, len(connectors()))
	}
	if passwordRE.MatchString(page) || !strings.Contains(page, "Can be generated when saving") {
		t.Error("the question shows a password or the form takes one as set")
	}
	v = formValues(t, page, "connector")
	if v.Get("c.name") != "Devices" || v.Get("c.label") != "" || v.Get("c.password") != "" || v.Get("c.preset") != "p:tls-server" {
		t.Errorf("the form changed: %v", v)
	}

	// Yes: generated, shown once, and it is the password stored.
	v.Set("action", "save-generate")
	r, page = post(create, v)
	m := passwordRE.FindStringSubmatch(page)
	if r.StatusCode != http.StatusOK || m == nil || !auth.CheckPassword(hash(), []byte(m[1])) {
		t.Fatalf("save-generate: %d, password shown: %v", r.StatusCode, m != nil)
	}

	// Editing: an empty password keeps the stored one without a question.
	old := hash()
	edit := "/db/dev/connectors/" + strconv.FormatInt(connectors()[0].ID, 10) + "/edit"
	v = formValues(t, get(edit), "connector")
	if v.Get("c.password") != "" {
		t.Error("the edit form carries a password")
	}
	v.Set("action", "save")
	if r, _ = post(edit, v); r.StatusCode != http.StatusSeeOther || hash() != old {
		t.Errorf("save unchanged: %d, or the password changed", r.StatusCode)
	}
	v.Set("template", "p:tls-server")
	v.Set("action", "apply")
	v.Set("c.password", typed)
	_, page = post(edit, v)
	v = formValues(t, page, "connector")
	v.Set("action", "save")
	if r, _ = post(edit, v); r.StatusCode != http.StatusSeeOther || !auth.CheckPassword(hash(), []byte(typed)) {
		t.Errorf("password typed before Apply not saved: %d", r.StatusCode)
	}
}

// TestConnectorOtherType checks that a connector of a type this version
// does not know is listed as such, and never treated as an EST connector.
func TestConnectorOtherType(t *testing.T) {
	ctx := context.Background()
	fx := newESTFixture(t)
	fx.createConnector(t, nil)
	h := fx.bg.Get("dev").Handle
	for _, stmt := range []string{
		"PRAGMA ignore_check_constraints = ON",
		`INSERT INTO connectors (id, uuid, type, name, label, enabled, config, created, modified) VALUES
			(50, '00000000-0000-7000-8000-000000000050', 'future', 'Other', 'other', 1, '{"version":9}', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`,
	} {
		if _, err := h.DB.SQL.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	h.Invalidate()
	snap, err := h.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	c := snap.Connector(50)
	if c == nil || snap.ConnectorByLabel(db.ConnectorEST, "other") != nil {
		t.Fatal("fixture connector")
	}
	if p := fx.srv.est.Problem(ctx, "dev", snap, c); p != "unsupported" {
		t.Errorf("EST problem %q", p)
	}
	if p := fx.srv.problemOf(ctx, "dev", snap, c); p != "unsupported" {
		t.Errorf("problem %q", p)
	}
	if o := fx.srv.est.Owners(ctx, "other"); len(o) != 0 {
		t.Errorf("EST owners %v", o)
	}
	if _, n := fx.srv.backgroundCounts(ctx, allDBs); n != 1 {
		t.Errorf("%d connectors serve, want 1", n)
	}

	cl := client(t, fx.ts)
	status := func(path string) int {
		t.Helper()
		r, err := cl.Get(fx.ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r.StatusCode
	}
	if s := status("/.well-known/est/other/cacerts"); s != http.StatusNotFound {
		t.Errorf("served over EST: %d", s)
	}
	if s := status("/.well-known/est/devices/cacerts"); s != http.StatusOK {
		t.Errorf("EST connector: %d", s)
	}
	csrf := login(t, fx.ts, cl)
	post := func(path string, v url.Values) *http.Response {
		t.Helper()
		v.Set("csrf", csrf)
		r, err := cl.PostForm(fx.ts.URL+path, v)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r
	}
	post("/db/dev/login", url.Values{"password": {"password1"}})
	r, err := cl.Get(fx.ts.URL + "/db/dev/connectors")
	if err != nil {
		t.Fatal(err)
	}
	b := body(t, r)
	if !strings.Contains(b, "does not support the connector") || strings.Contains(b, "the settings are incomplete") ||
		strings.Contains(b, `href="/db/dev/connectors/50"`) || strings.Contains(b, "/.well-known/est/other/") {
		t.Error("list treats the connector as EST")
	}
	const page = "/db/dev/connectors/50"
	for _, p := range []string{page, page + "/edit"} {
		if s := status(p); s != http.StatusNotFound {
			t.Errorf("GET %s: %d", p, s)
		}
	}
	for _, p := range []string{"/edit", "/password"} {
		if r := post(page+p, url.Values{}); r.StatusCode != http.StatusNotFound {
			t.Errorf("POST %s: %d", p, r.StatusCode)
		}
	}
	if snap, _ = h.Snapshot(ctx); snap.Connector(50).Config != `{"version":9}` {
		t.Error("settings changed")
	}
	// Switching off and deleting need no knowledge of the settings.
	if r := post(page+"/toggle", url.Values{}); r.Header.Get("Location") != "/db/dev/connectors" {
		t.Errorf("toggle: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if snap, _ = h.Snapshot(ctx); snap.Connector(50).Enabled {
		t.Error("not disabled")
	}
	post(page+"/delete", url.Values{"confirm": {"other"}})
	if snap, _ = h.Snapshot(ctx); snap.Connector(50) != nil || len(snap.Connectors) != 1 {
		t.Error("not deleted")
	}
}

// TestESTLargestKey: the request for a certificate with the largest
// signatures there are fits into what a client may send.
func TestESTLargestKey(t *testing.T) {
	fx := newESTFixture(t)
	pass := fx.createConnector(t, url.Values{"c.slhdsa.SLH-DSA-SHA2-256f": {"1"}})
	key, err := pki.GenerateKey(pki.KeySpec{Type: "SLH-DSA", Param: "SLH-DSA-SHA2-256f"})
	if err != nil {
		t.Fatal(err)
	}
	name, err := pki.BuildName([]pki.DNAttr{{Name: "CN", Value: "dev1.example.com"}}, "")
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.CreateRequest(name, nil, key, "")
	if err != nil {
		t.Fatal(err)
	}
	r := estPost(t, fx.ts.Client(), fx.ts.URL+"/.well-known/est/"+fx.label+"/simpleenroll", "est", pass, csr)
	if b := body(t, r); r.StatusCode != http.StatusOK {
		t.Errorf("a request of %d bytes: %d %s", len(csr), r.StatusCode, b)
	}
}
