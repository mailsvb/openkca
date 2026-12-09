package web

import (
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// TestProfiles creates a hierarchy through the purpose forms and checks
// what the profiles put into the certificates.
func TestProfiles(t *testing.T) {
	ts, _ := newTestServer(t)
	c := client(t, ts)
	csrf := login(t, ts, c)
	post := func(path string, v url.Values) *http.Response {
		t.Helper()
		v.Set("csrf", csrf)
		r, err := c.PostForm(ts.URL+path, v)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	get := func(path string) string {
		t.Helper()
		r, err := c.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		if r.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: %d", path, r.StatusCode)
		}
		return html.UnescapeString(body(t, r))
	}
	created := func(r *http.Response) string {
		t.Helper()
		loc := r.Header.Get("Location")
		if !strings.Contains(loc, "/item/") {
			t.Fatalf("not created: %d %q %s", r.StatusCode, loc, body(t, r))
		}
		return strings.Split(strings.Split(loc, "/item/")[1], "?")[0]
	}
	post("/", url.Values{"name": {"p"}, "password": {"password1"}, "password2": {"password1"}})
	post("/db/p/login", url.Values{"password": {"password1"}})

	page := get("/db/p/new")
	for _, want := range []string{"/db/p/create/root-ca", "/db/p/create/tls-server",
		"ECDSA P-384 · 20 years · CA, pathlen 1", "ECDSA P-256 · 397 days · serverAuth",
		`class="back-button" href="/db/p/certs"`, "<h1>Create certificate</h1>", `<a class="purpose" href="/db/p/new/cert">`, "<strong>Manual</strong>"} {
		if !strings.Contains(page, want) {
			t.Errorf("purpose page lacks %q", want)
		}
	}
	if strings.Contains(page, "/db/p/new/sshkey") || strings.Contains(page, "Full editor") {
		t.Error("the purpose page still offers keys for other tools or the full editor link")
	}
	if b := get("/db/p/create/root-ca"); !strings.Contains(b, `class="back-button" href="/db/p/new"`) ||
		!strings.Contains(b, "<h1>Root CA</h1>") || strings.Contains(b, `class="crumbs`) {
		t.Error("the root CA form has no back arrow to the chooser, or still shows the path")
	}
	if b := get("/db/p/new/cert"); !strings.Contains(b, `class="back-button" href="/db/p/new"`) || !strings.Contains(b, "<h1>Manual certificate</h1>") {
		t.Error("the full editor has no back arrow to the chooser")
	}

	// the summary follows the form
	r := post("/db/p/create/tls-server", url.Values{"action": {"summary"}, "hosts": {"a.example.org 10.1.2.3"}, "issuer": {"self"}})
	sum := html.UnescapeString(body(t, r))
	for _, want := range []string{"CN=a.example.org", "DNS:a.example.org", "IP:10.1.2.3", "random, 128 bit", "ECDSA with SHA-256 (from the key)"} {
		if !strings.Contains(sum, want) {
			t.Errorf("summary lacks %q", want)
		}
	}

	root := created(post("/db/p/create/root-ca", url.Values{"action": {"create"}, "cn": {"P Root"}, "org": {"P GmbH"}, "country": {"de"}}))
	b := get("/db/p/item/" + root)
	for _, want := range []string{"ECDSA-SHA384", "CA:TRUE", "pathlen:1", "Certificate Sign", "C=DE"} {
		if !strings.Contains(b, want) {
			t.Errorf("root lacks %q", want)
		}
	}
	if serial := regexp.MustCompile(`[0-9A-F]{32}`).FindString(b); serial == "" {
		t.Error("root has no 128 bit serial")
	}

	// an intermediate needs a CA
	if r := post("/db/p/create/intermediate-ca", url.Values{"action": {"create"}, "cn": {"Sub"}, "issuer": {"self"}}); r.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("self-signed intermediate: %d", r.StatusCode)
	}
	sub := created(post("/db/p/create/intermediate-ca", url.Values{"action": {"create"}, "cn": {"P Sub"}, "issuer": {root}}))
	if b := get("/db/p/item/" + sub); !strings.Contains(b, "pathlen:0") || !strings.Contains(b, "ECDSA-SHA384") {
		t.Error("intermediate lacks pathlen 0 or the root's SHA-384 signature")
	}

	// required fields
	if r := post("/db/p/create/tls-server", url.Values{"action": {"create"}, "issuer": {sub}}); r.StatusCode != http.StatusUnprocessableEntity ||
		!strings.Contains(body(t, r), "Enter at least one host name") {
		t.Error("TLS server without host names accepted")
	}
	if r := post("/db/p/create/smime", url.Values{"action": {"create"}, "email": {"no address"}, "issuer": {sub}}); r.StatusCode != http.StatusUnprocessableEntity {
		t.Error("S/MIME with a bad address accepted")
	}

	// RSA keys also encipher
	tls := created(post("/db/p/create/tls-server", url.Values{"action": {"create"}, "hosts": {"www.example.org\nexample.org"},
		"issuer": {sub}, "validity": {"90d"}, "newkey": {"RSA:2048"}}))
	b = get("/db/p/item/" + tls)
	for _, want := range []string{"TLS Web Server Authentication", "Key Encipherment", "DNS:example.org", "ECDSA-SHA256", "CA:FALSE"} {
		if !strings.Contains(b, want) {
			t.Errorf("TLS server lacks %q", want)
		}
	}
	mail := created(post("/db/p/create/smime", url.Values{"action": {"create"}, "email": {"a@example.org"}, "issuer": {sub}}))
	if b := get("/db/p/item/" + mail); !strings.Contains(b, "email:a@example.org") || !strings.Contains(b, "E-mail Protection") {
		t.Error("S/MIME certificate lacks address or usage")
	}

	// the full editor takes the form over, with its purpose
	r = post("/db/p/create/tls-server", url.Values{"action": {"editor"}, "hosts": {"x.example.org"}, "issuer": {sub}, "validity": {"90d"}})
	ed := html.UnescapeString(body(t, r))
	for _, want := range []string{`value="p:tls-server" selected`, `value="DNS:x.example.org"`, "validity (purpose: 397 days)", `name="hash"`} {
		if !strings.Contains(ed, want) {
			t.Errorf("editor from the form lacks %q", want)
		}
	}
	if !strings.Contains(ed, `class="card expert" hidden`) {
		t.Error("expert fields shown without the option")
	}
	// applying a purpose keeps the subject
	r = post("/db/p/new/cert", url.Values{"action": {"apply-ext"}, "template": {"p:code-signing"}, "dn.CN": {"kept"}, "keymode": {"new"}})
	ed = html.UnescapeString(body(t, r))
	if !strings.Contains(ed, `value="kept"`) || !strings.Contains(ed, `name="eku.codeSigning" value="1" checked`) {
		t.Error("applying a purpose lost the subject or did not set the usage")
	}
	// the expert switch in the editor keeps the form
	r = post("/db/p/new/cert", url.Values{"action": {"expert-on"}, "dn.CN": {"still"}})
	ed = html.UnescapeString(body(t, r))
	if !strings.Contains(ed, `value="still"`) || strings.Contains(ed, `class="card expert" hidden`) {
		t.Error("expert switch lost the form or did not show the fields")
	}

	// CA and request pages lead to the purposes
	if b := get("/db/p/new?signer=" + sub); strings.Contains(b, "create/root-ca") || !strings.Contains(b, "create/tls-server?signer="+sub) {
		t.Error("issuing from a CA offers a root CA or loses the CA")
	}
	if b := get("/db/p/new?signer=" + sub); !strings.Contains(b, `class="back-button" href="/db/p/item/`+sub+`"`) {
		t.Error("the chooser opened from a CA does not lead back to it")
	}
	if b := get("/db/p/create/tls-server?signer=" + sub); !strings.Contains(b, `href="/db/p/new?signer=`+sub+`"`) {
		t.Error("the form opened for a CA does not lead back to the chooser for that CA")
	}

	// the certificate tree: one icon per row, names aligned
	list := get("/db/p/certs")
	if !strings.Contains(list, `data-toggle-children`) || !strings.Contains(list, `twisty twisty-none`) || strings.Contains(list, `tree d1`) {
		t.Error("the certificate tree lacks its toggle or dash icons, or still indents")
	}

	// a CA's page: menu, overview and tables
	ca := get("/db/p/item/" + sub)
	for _, want := range []string{`<details class="menu keymenu">`, `data-open-dialog="dlg-rename"`, `data-open-dialog="dlg-delete"`,
		`data-open-dialog="dlg-revoke"`, `data-open-dialog="dlg-caprops"`, `data-open-dialog="dlg-export"`, `/to-template"`,
		`<h2>Overview</h2>`, `<dt>Serial number</dt>`, `<dt>MD5</dt>`, `id="dlg-revoke"`, `id="dlg-caprops"`} {
		if !strings.Contains(ca, want) {
			t.Errorf("CA page lacks %s", want)
		}
	}
	if strings.Contains(ca, `<h2>Actions</h2>`) || strings.Contains(ca, `<h2>Fingerprints</h2>`) {
		t.Error("the CA page still has the actions or fingerprints card")
	}
	// request, template and CRL pages share the layout
	itemPage := func(kind, path string, wants ...string) {
		t.Helper()
		b := get(path)
		for _, want := range append([]string{`<details class="menu keymenu">`, `data-open-dialog="dlg-rename"`,
			`data-open-dialog="dlg-delete"`, `id="dlg-delete"`, `<h2>Overview</h2>`}, wants...) {
			if !strings.Contains(b, want) {
				t.Errorf("%s page lacks %s", kind, want)
			}
		}
		for _, gone := range []string{`<h2>Actions</h2>`, `<h2>Fingerprints</h2>`, `<h2>Certificate signing request</h2>`} {
			if strings.Contains(b, gone) {
				t.Errorf("%s page still has %s", kind, gone)
			}
		}
	}
	req := created(post("/db/p/item/"+sub+"/to-request", url.Values{}))
	itemPage("request", "/db/p/item/"+req, `/signed"`, `/to-template"`, `/db/p/new?req=`+req, `<dt>MD5</dt>`, `data-open-dialog="dlg-export"`)
	tpl := created(post("/db/p/item/"+sub+"/to-template", url.Values{}))
	itemPage("template", "/db/p/item/"+tpl, `/item/`+tpl+`/edit"`, `/duplicate"`, `<h2>Stored values</h2>`)
	if b := get("/db/p/item/" + tpl + "?dialog=rename"); !regexp.MustCompile(`id="dlg-rename"[^>]* open data-autoopen`).MatchString(b) {
		t.Error("?dialog=rename does not open the template's rename dialog")
	}
	post("/db/p/item/"+sub+"/crl/now", url.Values{})
	m := regexp.MustCompile(`/db/p/item/(\d+)"`).FindStringSubmatch(get("/db/p/crls"))
	if m == nil {
		t.Fatal("no CRL after re-signing")
	}
	itemPage("CRL", "/db/p/item/"+m[1], `/item/`+sub+`/revocations"`, `revoked certificate`, `<dt>CRL number</dt>`)
	// a CRL lives under its CA: back and delete lead there
	if b := get("/db/p/item/" + m[1]); !strings.Contains(b, `class="back-button" href="/db/p/item/`+sub+`"`) ||
		!strings.Contains(b, `href="/db/p/certs" aria-current="page"`) {
		t.Error("the CRL page does not belong to its CA")
	}
	if r := post("/db/p/item/"+m[1]+"/delete", url.Values{"confirm": {"1"}}); r.Header.Get("Location") != "/db/p/item/"+sub+"?notice=deleted" {
		t.Errorf("deleting a CRL leads to %q", r.Header.Get("Location"))
	}

	// every view reached from an item leads back to it
	backTo := func(path, item string) {
		t.Helper()
		b := get(path)
		if !strings.Contains(b, `class="back-button" href="/db/p/item/`+item+`"`) || strings.Contains(b, `class="crumbs`) {
			t.Errorf("%s does not lead back to item %s", path, item)
		}
	}
	backTo("/db/p/item/"+sub+"/revocations", sub)
	backTo("/db/p/item/"+sub+"/renew", sub)
	backTo("/db/p/item/"+sub+"/crl", sub)
	backTo("/db/p/item/"+tpl+"/edit", tpl)
	backTo("/db/p/new/cert?similar="+sub+"&back=/db/p/item/"+sub, sub)
	backTo("/db/p/new/request?similar="+req+"&back=/db/p/item/"+req, req)
	backTo("/db/p/new/request?template="+tpl+"&back=/db/p/item/"+tpl, tpl)
	for id, want := range map[string]string{sub: "similar=" + sub + "&back=/db/p/item/" + sub, tpl: "template=" + tpl + "&back=/db/p/item/" + tpl} {
		if !strings.Contains(get("/db/p/item/"+id), want) {
			t.Errorf("item %s's menu does not pass itself as back", id)
		}
	}
	if b := get("/db/p/new/cert?template=" + tpl); !strings.Contains(b, `class="back-button" href="/db/p/new"`) {
		t.Error("a template card of the chooser does not lead back to the chooser")
	}
	if b := get("/db/p/new/cert?back=https://evil.example/"); !strings.Contains(b, `class="back-button" href="/db/p/new"`) || strings.Contains(b, "evil.example") {
		t.Error("a foreign back target is not ignored")
	}
	r = post("/db/p/new/cert", url.Values{"back": {"/db/p/item/" + sub}, "name": {""}})
	if b := html.UnescapeString(body(t, r)); !strings.Contains(b, `class="back-button" href="/db/p/item/`+sub+`"`) || !strings.Contains(b, `name="back" value="/db/p/item/`+sub+`"`) {
		t.Error("a failed submit loses the editor's origin")
	}

	r = post("/db/p/item/"+sub+"/revoke", url.Values{"reason": {"x"}})
	if loc := r.Header.Get("Location"); !strings.Contains(loc, "dialog=revoke") {
		t.Errorf("a failed revoke does not reopen its dialog: %q", loc)
	}
}

func TestBackPath(t *testing.T) {
	for in, want := range map[string]string{
		"/db/x/new/key":       "/db/x/new/key",
		"https://evil/db/x/":  "/db/x/",
		"/db/x//evil.example": "/db/x/",
		"/db/y/new":           "/db/x/",
	} {
		if got := backPath(in, "x"); got != want {
			t.Errorf("backPath(%q) = %q, want %q", in, got, want)
		}
	}
}
