package web

import (
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// TestKeyPageAndStatus checks the database status menu, the key page's
// header actions, overview and "used by" table, and that a failed rename
// opens its dialog again.
func TestKeyPageAndStatus(t *testing.T) {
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
		return html.UnescapeString(body(t, r))
	}
	post("/", url.Values{"name": {"kp"}, "password": {"password1"}, "password2": {"password1"}})
	post("/db/kp/login", url.Values{"password": {"password1"}})

	// A new database has no backup code: the status menu warns.
	keys := get("/db/kp/keys")
	if !strings.Contains(keys, `data-status="warn"`) || !strings.Contains(keys, `data-alert="nobackup"`) {
		t.Error("the status menu does not warn about the missing backup code")
	}
	if strings.Contains(keys, `class="warn small nobackup"`) {
		t.Error("the backup code banner is still shown")
	}
	if !strings.Contains(keys, `class="button secondary icon-only"`) {
		t.Error("the columns control is not an icon button")
	}
	if !strings.Contains(keys, `data-needs-selection`) || strings.Contains(keys, `href="/db/kp/new/sshkey"`) {
		t.Error("the keys toolbar lacks the selection-bound export button or still has separate new key buttons")
	}

	cert := url.Values{"name": {"Root"}, "dn.CN": {"Root CN"}, "keymode": {"new"}, "newkey": {"EC:P-256"},
		"signer": {"self"}, "hash": {"sha256"}, "notbefore": {"2026-01-01T00:00"}, "validn": {"10"}, "validunit": {"y"},
		"ca": {"1"}, "bccritical": {"1"}, "subkey": {"1"}, "ku.5": {"1"}, "ku.6": {"1"}}
	r := post("/db/kp/new/cert", cert)
	loc := r.Header.Get("Location")
	if !strings.Contains(loc, "/item/") {
		t.Fatalf("no certificate created: %d %s", r.StatusCode, body(t, r))
	}
	certPage := get(strings.Split(loc, "?")[0])
	if !strings.Contains(certPage, `class="back-button" href="/db/kp/certs"`) {
		t.Error("the certificate page has no back arrow to the certificates")
	}
	m := regexp.MustCompile(`<dt>Public key</dt><dd><a href="/db/kp/item/(\d+)"`).FindStringSubmatch(certPage)
	if m == nil {
		t.Fatal("no key link on the certificate page")
	}
	keyPath := "/db/kp/item/" + m[1]

	page := get(keyPath)
	for _, want := range []string{
		`class="back-button" href="/db/kp/keys"`, `data-open-dialog="dlg-export"`, `data-open-dialog="dlg-rename"`,
		`data-open-dialog="dlg-password"`, `data-open-dialog="dlg-check"`, `data-open-dialog="dlg-delete"`,
		`/item/` + m[1] + `/ssh"`, `id="dlg-export"`, `<h2>Overview</h2>`, `<dt>SHA-1</dt>`,
		`<td>Certificate</td><td>Root CN</td><td>Root CN</td>`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("key page lacks %s", want)
		}
	}
	if strings.Contains(page, `<h2>Actions</h2>`) {
		t.Error("key page still has the actions card")
	}

	r = post(keyPath+"/rename", url.Values{"name": {" "}})
	if loc := r.Header.Get("Location"); !strings.Contains(loc, "dialog=rename") {
		t.Fatalf("failed rename does not reopen its dialog: %q", loc)
	}
	page = get(r.Header.Get("Location"))
	if !regexp.MustCompile(`id="dlg-rename"[^>]* open data-autoopen`).MatchString(page) {
		t.Error("the rename dialog is not open after a failed rename")
	}

	// With a backup code the status is fine.
	post("/db/kp/methods/backup-code", url.Values{})
	if b := get("/db/kp/keys"); !strings.Contains(b, `data-status="ok"`) {
		t.Error("the status is not ok with a backup code")
	}
}
