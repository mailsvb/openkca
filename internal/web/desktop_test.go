package web

import (
	"bytes"
	"errors"
	"html"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/mailsvb/openkca/internal/auth"
	"github.com/mailsvb/openkca/internal/background"
	"github.com/mailsvb/openkca/internal/i18n"
	"github.com/mailsvb/openkca/internal/store"
)

// desktopApp is the pages as the desktop app has them, and its window.
type desktopApp struct {
	*http.Client
	srv     *Server
	url     string
	csrf    string
	saveTo  string // where the user saves the next file, "" for nowhere
	saveErr error
	asked   []string // the names suggested
	printed int
	failed  []error
}

func newDesktop(t *testing.T) *desktopApp {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cat, err := i18n.Load()
	if err != nil {
		t.Fatal(err)
	}
	cat.Variant = "desktop"
	bg, err := background.Open(t.Context(), st, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := &desktopApp{}
	ts := httptest.NewUnstartedServer(nil)
	a.srv, err = New(Config{Store: st, Users: auth.LocalUsers("sven"), Catalog: cat, Background: bg, NoDeviceBinding: true,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Desktop: &Desktop{Addr: ts.Listener.Addr().String(),
			Save:   func(name string) (string, error) { a.asked = append(a.asked, name); return a.saveTo, a.saveErr },
			Print:  func() { a.printed++ },
			Failed: func(err error) { a.failed = append(a.failed, err) }}})
	if err != nil {
		t.Fatal(err)
	}
	ts.Config.Handler = a.srv
	ts.Start()
	t.Cleanup(func() { ts.Close(); a.srv.dbs.CloseAll() })
	a.url = ts.URL
	a.Client = client(t, ts)
	r, err := a.Get(a.srv.DesktopURL())
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != "/" {
		t.Fatalf("the window's address answers %d %q", r.StatusCode, r.Header.Get("Location"))
	}
	m := csrfRE.FindStringSubmatch(a.page(t, "/"))
	if m == nil {
		t.Fatal("no CSRF token on the start page")
	}
	a.csrf = m[1]
	return a
}

func (a *desktopApp) page(t *testing.T, path string) string {
	t.Helper()
	r, err := a.Get(a.url + path)
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode != http.StatusOK {
		t.Fatalf("%s: %d", path, r.StatusCode)
	}
	return body(t, r)
}

func (a *desktopApp) post(t *testing.T, path string, v url.Values) *http.Response {
	t.Helper()
	if v == nil {
		v = url.Values{}
	}
	v.Set("csrf", a.csrf)
	r, err := a.PostForm(a.url+path, v)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Body.Close() })
	return r
}

// open gives the import page a file, with "Import database" on or off, and
// returns where that leads to.
func (a *desktopApp) open(t *testing.T, filename string, data []byte, keep bool) string {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if keep {
		mw.WriteField("import", "1")
	}
	fw, _ := mw.CreateFormFile("file", filename)
	fw.Write(data)
	mw.Close()
	req, _ := http.NewRequest("POST", a.url+"/import", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("X-CSRF-Token", a.csrf)
	r, err := a.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	return r.Header.Get("Location")
}

// create makes a database and leaves it open.
func (a *desktopApp) create(t *testing.T, name string) {
	t.Helper()
	pw := "database password"
	a.post(t, "/", url.Values{"name": {name}, "password": {pw}, "password2": {pw}})
	r := a.post(t, "/db/"+name+"/login", url.Values{"password": {pw}})
	if l := r.Header.Get("Location"); l != "/db/"+name+"/" {
		t.Fatalf("opening the database leads to %q", l)
	}
}

// TestDesktopWindowOnly: only the app's window gets in, and only under the
// app's own address.
func TestDesktopWindowOnly(t *testing.T) {
	a := newDesktop(t)
	jar, _ := cookiejar.New(nil)
	other := &http.Client{Jar: jar}
	for _, p := range []string{"/", "/new", "/db/x/certs", "/desktop/start", "/desktop/start?t=", "/desktop/start?t=guess"} {
		r, err := other.Get(a.url + p)
		if err != nil {
			t.Fatal(err)
		}
		if b := body(t, r); r.StatusCode != http.StatusForbidden || strings.Contains(b, "<") {
			t.Errorf("another program got %d for %s: %.200s", r.StatusCode, p, b)
		}
	}
	// A new address does not end the window's session, and is good once.
	start := a.srv.DesktopURL()
	r, _ := other.Get(start)
	r.Body.Close()
	if r.Request.URL.Path != "/" {
		t.Errorf("the address leads to %s", r.Request.URL)
	}
	if r, _ = http.Get(start); r.StatusCode != http.StatusForbidden {
		t.Errorf("the address works twice: %d", r.StatusCode)
	}
	r.Body.Close()
	if r, _ = a.Get(start); r.StatusCode != http.StatusSeeOther {
		t.Errorf("the window that loads its address again gets %d", r.StatusCode)
	}
	// A website whose name leads to this computer.
	req, _ := http.NewRequest("GET", a.url+"/", nil)
	req.Host = "evil.example:" + req.URL.Port()
	for _, c := range a.Jar.Cookies(req.URL) {
		req.AddCookie(c)
	}
	if r, _ = http.DefaultClient.Do(req); r.StatusCode != http.StatusForbidden {
		t.Errorf("a request for another host gets %d", r.StatusCode)
	}
	r.Body.Close()
}

// TestDesktopPages: the pages have nothing that only a server has.
func TestDesktopPages(t *testing.T) {
	a := newDesktop(t)
	a.create(t, "desk")
	for _, p := range []string{"/", "/new", "/new/create", "/new/import", "/oid", "/dh", "/inspect", "/db/desk/certs", "/db/desk/keys",
		"/db/desk/requests", "/db/desk/templates", "/db/desk/trash", "/db/desk/audit", "/db/desk/options", "/db/desk/methods", "/db/desk/blocked"} {
		b := a.page(t, p)
		for _, no := range []string{`/logout"><`, `href="/profile`, `href="/users`, `href="/events`, `action="/logout"`, `id="session"`, "/connectors",
			"newmethod-passkey", "newmethod-security-key", "newmethod-server-passkey", "newmethod-background", "configuration file", "sign in"} {
			if strings.Contains(b, no) {
				t.Errorf("%s has %q", p, no)
			}
		}
	}
	for _, p := range []string{"/login", "/logout", "/session", "/profile", "/users", "/events", "/welcome", "/healthz", "/acme/x/directory",
		"/.well-known/est/x/cacerts", "/db/desk/connectors"} {
		if r, _ := a.Get(a.url + p); r.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %d", p, r.StatusCode)
		}
	}
	// Who did what is in the database's audit log, by the name of the
	// computer's user.
	if b := a.page(t, "/db/desk/audit"); !strings.Contains(b, "sven") {
		t.Error("the audit log does not name the user")
	}
}

// TestDesktopImport: the user sees where the copy of an imported database
// goes and that the original stays. The import has no messages after that.
func TestDesktopImport(t *testing.T) {
	a := newDesktop(t)
	dir := html.EscapeString(a.srv.store.Dir)
	for _, p := range []string{"/new/import", "/new/create"} {
		if b := a.page(t, p); !strings.Contains(b, dir) {
			t.Errorf("%s does not say that databases go to %s", p, dir)
		}
	}
	original := filepath.Join("../../testdata/xdb", "sample.xdb")
	before, err := os.ReadFile(original)
	if err != nil {
		t.Fatal(err)
	}
	target := a.open(t, "sample.xdb", before, true)
	if b := a.page(t, "/new/import"); !strings.Contains(b, "original") {
		t.Error("the import page does not say that the original stays")
	}
	// From here on the import speaks neither of files that are gone nor of
	// the original.
	quiet := func(name, b string) {
		t.Helper()
		for _, no := range []string{"deleted", "replace", "original", "unchanged", "takes its place", `data-level="success"`} {
			if strings.Contains(strings.ToLower(b), no) {
				t.Errorf("%s has %q", name, no)
			}
		}
	}
	b := a.page(t, target)
	quiet("the page after the import", b)
	if !strings.Contains(b, html.EscapeString(filepath.Join(a.srv.store.Dir, "sample.xdb"))) {
		t.Error("the page after the import does not show where the copy is")
	}
	r := a.post(t, "/db/sample.xdb/login", url.Values{"password": {"secret"}})
	if l := r.Header.Get("Location"); l != "/db/sample.xdb/converting" {
		t.Fatalf("opening the copy leads to %q", l)
	}
	for range 50 {
		if r, err = a.Get(a.url + "/db/sample.xdb/converting"); err != nil {
			t.Fatal(err)
		}
		b := body(t, r)
		if r.StatusCode == http.StatusSeeOther {
			break
		}
		quiet("the progress page", b)
	}
	if l := r.Header.Get("Location"); l != "/db/sample/keys" {
		t.Errorf("the import ends at %q", l)
	}
	if after, _ := os.ReadFile(original); !bytes.Equal(before, after) {
		t.Error("the original was changed")
	}
}

// TestDesktopNoLimits: neither the session nor a database ends by itself.
func TestDesktopNoLimits(t *testing.T) {
	a := newDesktop(t)
	a.create(t, "desk")
	if a.srv.auth.Idle != 0 || a.srv.auth.Max != 0 || a.srv.dbs.Idle != 0 {
		t.Errorf("the limits are %v, %v and %v", a.srv.auth.Idle, a.srv.auth.Max, a.srv.dbs.Idle)
	}
	a.srv.auth.Sweep()
	a.srv.dbs.Sweep()
	a.page(t, "/db/desk/certs")
}

// TestDesktopSave: a download is saved where the user says and the window
// keeps its page.
func TestDesktopSave(t *testing.T) {
	a := newDesktop(t)
	a.create(t, "desk")
	dir := t.TempDir()
	export := func() {
		t.Helper()
		r := a.post(t, "/db/desk/audit/export", url.Values{"format": {"csv"}})
		if b := body(t, r); r.StatusCode != http.StatusNoContent || b != "" || r.Header.Get("Content-Disposition") != "" {
			t.Errorf("the window got %d, %q, %q", r.StatusCode, r.Header.Get("Content-Disposition"), b)
		}
	}
	a.saveTo = filepath.Join(dir, "log.csv")
	export()
	if len(a.asked) != 1 || !strings.HasPrefix(a.asked[0], "desk-audit-") || !strings.HasSuffix(a.asked[0], ".csv") {
		t.Errorf("the suggested names are %q", a.asked)
	}
	b, err := os.ReadFile(a.saveTo)
	if err != nil || !strings.Contains(string(b), "database.create") {
		t.Errorf("the file has %q, %v", b, err)
	}
	if fi, _ := os.Stat(a.saveTo); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("the file's permissions are %v", fi.Mode())
	}

	// Cancelled: nothing happens.
	a.saveTo = ""
	export()
	// It cannot be saved there: the user is told.
	a.saveTo = filepath.Join(dir, "missing", "log.csv")
	export()
	a.saveTo, a.saveErr = "", errors.New("no dialog")
	export()
	if len(a.failed) != 2 {
		t.Errorf("the user was told of %v", a.failed)
	}
	if l, _ := os.ReadDir(dir); len(l) != 1 {
		t.Errorf("the folder has %v", l)
	}

	// A text of the page, such as a backup code.
	a.saveTo, a.saveErr, a.asked = filepath.Join(dir, "code.txt"), nil, nil
	r := a.post(t, "/desktop/save", url.Values{"name": {"../a:b/code.txt"}, "text": {"1234\n"}})
	if b, _ := os.ReadFile(a.saveTo); r.StatusCode != http.StatusNoContent || string(b) != "1234\n" || a.asked[0] != ".._a_b_code.txt" && a.asked[0] != "_a_b_code.txt" {
		t.Errorf("saving a text: %d, %q as %q", r.StatusCode, b, a.asked)
	}
	a.asked = nil
	r = a.post(t, "/desktop/save", url.Values{"name": {"x"}, "text": {strings.Repeat("x", maxSaveText)}})
	if r.StatusCode == http.StatusNoContent || a.asked != nil {
		t.Errorf("a text that is too large: %d, asked %q", r.StatusCode, a.asked)
	}
	a.post(t, "/desktop/print", nil)
	if a.printed != 1 {
		t.Errorf("printed %d times", a.printed)
	}
}

func TestSaveName(t *testing.T) {
	for in, want := range map[string]string{"ca.pem": "ca.pem", "": "openkca", " .. ": "openkca", "Büro: CA/1.pem": "Büro_ CA_1.pem", "a\nb": "a_b"} {
		if got := saveName(in); got != want {
			t.Errorf("saveName(%q) = %q, want %q", in, got, want)
		}
	}
}
