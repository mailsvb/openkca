package web

import (
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// uiClient signs in to a test server, creates and opens the database name
// and returns helpers to post (with the CSRF token) and get a page.
func uiClient(t *testing.T, name string) (post func(string, url.Values) *http.Response, get func(string) string) {
	t.Helper()
	ts, _ := newTestServer(t)
	c := client(t, ts)
	csrf := login(t, ts, c)
	post = func(path string, v url.Values) *http.Response {
		t.Helper()
		v.Set("csrf", csrf)
		r, err := c.PostForm(ts.URL+path, v)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	get = func(path string) string {
		t.Helper()
		r, err := c.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		b := body(t, r)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", path, r.StatusCode)
		}
		return html.UnescapeString(b)
	}
	post("/", url.Values{"name": {name}, "password": {"password1"}, "password2": {"password1"}})
	post("/db/"+name+"/login", url.Values{"password": {"password1"}})
	return post, get
}

func idFrom(t *testing.T, r *http.Response) string {
	t.Helper()
	loc := r.Header.Get("Location")
	if !strings.Contains(loc, "/item/") {
		t.Fatalf("no redirect to an item: %d %q", r.StatusCode, loc)
	}
	return strings.TrimSuffix(strings.Split(strings.Split(loc, "/item/")[1], "?")[0], "/")
}

func TestExpertSwitch(t *testing.T) {
	post, get := uiClient(t, "ex")
	page := get("/db/ex/keys?q=abc&notice=deleted")
	if !strings.Contains(page, `class="icon-button expert-switch" aria-pressed="false"`) {
		t.Fatal("app bar lacks the expert switch, or it is on")
	}
	if !strings.Contains(page, `name="back" value="/db/ex/keys?q=abc"`) || !strings.Contains(page, `name="expert" value="yes"`) {
		t.Fatal("expert switch does not return to the page, or does not switch on")
	}
	if p := get("/db/ex/new/key"); strings.Contains(p, "shown with expert fields") || strings.Contains(p, "Show expert fields") {
		t.Fatal("new key page still has the hidden-types note or the old switch")
	}
	if r := post("/db/ex/expert", url.Values{"expert": {"yes"}, "back": {"/db/ex/keys?q=abc"}}); r.Header.Get("Location") != "/db/ex/keys?q=abc" {
		t.Fatalf("switch: %d %q", r.StatusCode, r.Header.Get("Location"))
	}
	if p := get("/db/ex/keys"); !strings.Contains(p, `aria-pressed="true"`) || !strings.Contains(p, `name="expert" value="no"`) {
		t.Fatal("switch not shown as on")
	}
	// On the editor the switch submits the editor's form and keeps typed input.
	ed := get("/db/ex/new/cert")
	if !regexp.MustCompile(`<button type="submit" form="editor" formnovalidate data-inplace name="action" value="expert-off" class="icon-button expert-switch" aria-pressed="true"`).MatchString(ed) {
		t.Fatal("editor's switch does not submit the editor")
	}
	r := post("/db/ex/new/cert", url.Values{"action": {"expert-off"}, "subj.0.key": {"CN"}, "subj.0.val": {"kept value"}})
	b := html.UnescapeString(body(t, r))
	if r.StatusCode != http.StatusOK || !strings.Contains(b, "kept value") || !strings.Contains(b, `value="expert-on" class="icon-button expert-switch" aria-pressed="false"`) {
		t.Fatal("editor switch lost the input or did not switch off")
	}
}

// inOrder reports whether page holds every string, in this order.
func inOrder(page string, want ...string) bool {
	at := 0
	for _, w := range want {
		i := strings.Index(page[at:], w)
		if i < 0 {
			return false
		}
		at += i + len(w)
	}
	return true
}

func TestKeyDefaults(t *testing.T) {
	post, get := uiClient(t, "kd")
	// Built-in defaults, without expert fields: three cards and nothing else,
	// on every page that makes a certificate key.
	for _, path := range []string{"/db/kd/new/key", "/db/kd/new/cert", "/db/kd/create/tls-server"} {
		p := get(path)
		if !inOrder(p, "<strong>ECDSA P-384</strong>", "<strong>RSA 3072</strong>", "<strong>ML-DSA-65</strong>") ||
			!strings.Contains(p, `value="EC:P-384" checked`) || strings.Contains(p, `class="keyfam"`) ||
			!strings.Contains(p, "Post-quantum signatures (FIPS 204)") {
			t.Errorf("%s: not the three default cards only", path)
		}
	}
	if p := get("/db/kd/create/smime"); !strings.Contains(p, `value="RSA:3072" checked`) {
		t.Error("S/MIME preset does not preselect its RSA default")
	}
	for k, v := range map[string]string{"default_key_ec": "EC:P-521", "default_key_rsa": "RSA:4096", "default_key_mldsa": "ML-DSA:ML-DSA-87",
		"default_key_eddsa": "Ed448"} {
		if r := post("/db/kd/options/"+k, url.Values{"value": {v}}); strings.Contains(r.Header.Get("Location"), "reauth") {
			t.Fatalf("option %s needs confirmation: %s", k, r.Header.Get("Location"))
		}
	}
	p := get("/db/kd/new/key")
	if !inOrder(p, "<strong>ECDSA P-521</strong>", "not Chrome for TLS", "<strong>RSA 4096</strong>", "<strong>ML-DSA-87</strong>") ||
		!strings.Contains(p, `value="EC:P-521" checked`) {
		t.Fatal("new key page does not follow the database defaults")
	}
	if p := get("/db/kd/new/cert"); !strings.Contains(p, `name="newkey" value="EC:P-521" checked`) {
		t.Fatal("editor does not preselect the default")
	}
	if p := get("/db/kd/new/keytype"); !strings.Contains(p, "ECDSA P-521 · RSA 4096 · ML-DSA-87") ||
		!strings.Contains(p, "Ed25519 · ECDSA P-521 · RSA 4096") || !strings.Contains(p, "Ed25519 / X25519 · RSA 4096 · ECDSA / ECDH P-521") {
		t.Fatal("key type page summaries do not follow the defaults")
	}
	// SSH: EdDSA, ECDSA, RSA; Ed448 has no SSH form, so Ed25519 stays.
	ssh := get("/db/kd/new/sshkey")
	if !inOrder(ssh, "<strong>Ed25519</strong>", "<strong>ECDSA P-521</strong>", "<strong>RSA 4096</strong>") ||
		!strings.Contains(ssh, `value="Ed25519" checked`) || strings.Contains(ssh, `value="RSA:2048"`) {
		t.Fatal("SSH key page: wrong cards")
	}
	// OpenPGP: EdDSA, RSA, ECDSA; Ed448 stays below the cards.
	pgp := get("/db/kd/new/pgpkey")
	if !inOrder(pgp, "<strong>Ed25519 / X25519</strong>", "<strong>RSA 4096</strong>", "<strong>ECDSA / ECDH P-521</strong>") ||
		strings.Contains(pgp, `value="Ed448"`) || strings.Contains(pgp, "brainpool") {
		t.Fatal("OpenPGP key page: wrong cards")
	}
	// With expert fields every family follows, without the card variants.
	post("/db/kd/expert", url.Values{"expert": {"yes"}, "back": {"/db/kd/new/key"}})
	p = get("/db/kd/new/key")
	for _, want := range []string{`value="EC:P-256"`, `value="RSA:3072"`, `value="ML-DSA:ML-DSA-65"`, `value="Ed448"`, `value="X25519"`,
		`value="ML-KEM:ML-KEM-1024"`, `value="SLH-DSA:SLH-DSA-SHA2-128s"`, "Hash-based post-quantum signatures"} {
		if !strings.Contains(p, want) {
			t.Errorf("expert key page lacks %s", want)
		}
	}
	if strings.Count(p, `value="EC:P-521"`) != 1 {
		t.Error("the card's variant is offered twice")
	}
	if ssh := get("/db/kd/new/sshkey"); !strings.Contains(ssh, `value="RSA:2048"`) || !strings.Contains(ssh, `value="EC:P-256"`) {
		t.Error("expert SSH page lacks the other variants")
	}
	if pgp := get("/db/kd/new/pgpkey"); !strings.Contains(pgp, `value="Ed448"`) || !strings.Contains(pgp, `value="EC:brainpoolP384r1"`) ||
		!strings.Contains(pgp, `value="Composite:MLDSA65-Ed25519-SHA512"`) {
		t.Error("expert OpenPGP page lacks the other variants")
	}
	if p := get("/db/kd/create/tls-server"); !strings.Contains(p, `value="Ed25519"`) {
		t.Error("expert preset lacks the other families")
	}
	if r := post("/db/kd/new/key", url.Values{"name": {"k"}, "type": {"EC:P-521"}}); idFrom(t, r) == "" {
		t.Fatal("no key")
	}
}

func TestBulkDelete(t *testing.T) {
	post, get := uiClient(t, "bd")
	a := idFrom(t, post("/db/bd/new/key", url.Values{"name": {"alpha"}, "type": {"EC:P-256"}}))
	b := idFrom(t, post("/db/bd/new/key", url.Values{"name": {"beta"}, "type": {"EC:P-256"}}))
	idFrom(t, post("/db/bd/new/key", url.Values{"name": {"gamma"}, "type": {"EC:P-256"}}))
	page := get("/db/bd/keys")
	if !strings.Contains(page, `data-select-all="selform"`) || !strings.Contains(page, `formaction="/db/bd/delete"`) ||
		!strings.Contains(page, `id="dlg-delete"`) {
		t.Fatal("key list lacks select-all, Delete or its dialog")
	}
	// Export of the selection goes to the export page.
	if r := post("/db/bd/export", url.Values{"id": {a, b}, "tab": {"keys"}}); r.StatusCode != http.StatusSeeOther ||
		r.Header.Get("Location") != "/db/bd/export?id="+a+"&id="+b {
		t.Fatalf("export of the selection: %d %q", r.StatusCode, r.Header.Get("Location"))
	}
	// Without confirm the list asks in the dialog, and nothing changes.
	r := post("/db/bd/delete", url.Values{"id": {a, b}, "tab": {"keys"}})
	if bd := body(t, r); r.StatusCode != http.StatusOK || !regexp.MustCompile(`id="dlg-delete"[^>]* open`).MatchString(bd) ||
		!strings.Contains(bd, `value="`+a+`" form="selform" aria-label="Select" checked`) {
		t.Fatal("delete without confirm: no open dialog")
	}
	if p := get("/db/bd/trash"); strings.Contains(p, "alpha") {
		t.Fatal("deleted without confirm")
	}
	r = post("/db/bd/delete", url.Values{"id": {a, b}, "tab": {"keys"}, "confirm": {"1"}})
	if loc := r.Header.Get("Location"); loc != "/db/bd/keys?notice=deleted.n&n=2" {
		t.Fatalf("delete: %q", loc)
	}
	if p := get("/db/bd/keys?notice=deleted.n&n=2"); strings.Contains(p, ">alpha<") || strings.Contains(p, ">beta<") ||
		!strings.Contains(p, ">gamma<") || !strings.Contains(p, "Items moved to the trash: 2.") {
		t.Fatal("wrong keys deleted, or no notice")
	}
	if p := get("/db/bd/trash"); !strings.Contains(p, "alpha") || !strings.Contains(p, "beta") {
		t.Fatal("deleted keys not in the trash")
	}
	if r := post("/db/bd/delete", url.Values{"id": {a}, "tab": {"nope"}, "confirm": {"1"}}); r.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown tab: %d", r.StatusCode)
	}
	for _, tab := range []string{"certs", "requests", "templates", "connectors"} {
		if p := get("/db/bd/" + tab); !strings.Contains(p, `data-select-all=`) || !strings.Contains(p, `data-confirm-dialog="dlg-delete"`) {
			t.Errorf("%s lacks select-all or Delete", tab)
		}
	}
	for _, tab := range []string{"audit", "options"} {
		if p := get("/db/bd/" + tab); strings.Contains(p, `data-confirm-dialog="dlg-delete"`) {
			t.Errorf("%s has a Delete button", tab)
		}
	}
}

func TestConnectorBulkDelete(t *testing.T) {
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
	post("/db/dev/login", url.Values{"password": {"password1"}})
	r, _ := c.Get(fx.ts.URL + "/db/dev/connectors")
	m := regexp.MustCompile(`name="id" value="(\d+)" form="connsel"`).FindStringSubmatch(body(t, r))
	if m == nil {
		t.Fatal("connector row has no checkbox")
	}
	r = post("/db/dev/connectors/delete", url.Values{"id": {m[1]}})
	if b := body(t, r); !regexp.MustCompile(`id="dlg-delete"[^>]* open`).MatchString(b) {
		t.Fatal("connector delete without confirm: no open dialog")
	}
	r = post("/db/dev/connectors/delete", url.Values{"id": {m[1]}, "confirm": {"1"}})
	if loc := r.Header.Get("Location"); loc != "/db/dev/connectors?notice=deleted&n=1" {
		t.Fatalf("connector delete: %q", loc)
	}
	r, _ = c.Get(fx.ts.URL + "/db/dev/connectors?notice=deleted&n=1")
	if b := body(t, r); strings.Contains(b, "/.well-known/est/devices/") || !strings.Contains(b, "Connectors deleted: 1.") {
		t.Fatal("connector still listed, or no notice")
	}
}
