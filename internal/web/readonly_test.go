package web

import (
	"bytes"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/mailsvb/openkca/internal/store"
)

var (
	dbFormRE = regexp.MustCompile(`(?:action|formaction|hx-post)="(/db/[^"]*)"`)
	dbLinkRE = regexp.MustCompile(`(?:href|data-src|hx-get)="(/db/[^"]*)"`)
)

// openReadOnly opens the sample XCA database without importing it.
func openReadOnly(t *testing.T, a *desktopApp) {
	t.Helper()
	data, err := os.ReadFile("../../testdata/xdb/sample.xdb")
	if err != nil {
		t.Fatal(err)
	}
	if l := a.open(t, "sample.xdb", data, false); l != "/?db=sample" {
		t.Fatalf("opening a file leads to %q", l)
	}
	r := a.post(t, "/db/sample/login", url.Values{"password": {"secret"}})
	if l := r.Header.Get("Location"); l != "/db/sample/converting" {
		t.Fatalf("the password leads to %q", l)
	}
	for range 50 {
		if r, err = a.Get(a.url + "/db/sample/converting"); err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode == http.StatusSeeOther {
			break
		}
	}
	if l := r.Header.Get("Location"); l != "/db/sample/keys" {
		t.Fatalf("the conversion ends at %q", l)
	}
}

// approve confirms action with the password.
func (a *desktopApp) approve(t *testing.T, name, password, action string) string {
	t.Helper()
	req, _ := http.NewRequest("POST", a.url+"/db/"+name+"/methods/confirm", strings.NewReader(url.Values{"password": {password}, "approve": {action}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-CSRF-Token", a.csrf)
	r, err := a.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`"approval":"([^"]+)"`).FindStringSubmatch(body(t, r))
	if m == nil {
		t.Fatalf("%s is not approved: %d", action, r.StatusCode)
	}
	return m[1]
}

// TestReadOnly: every page of a database opened read-only is there and
// offers nothing that the database refuses.
func TestReadOnly(t *testing.T) {
	a := newDesktop(t)
	if b := a.page(t, "/new/import"); !strings.Contains(b, `name="import" value="1" checked`) || !strings.Contains(b, "Import database") {
		t.Error("the import page has no switch that is on")
	}
	openReadOnly(t, a)
	if b := a.page(t, "/"); !strings.Contains(b, "sample.xdb") || !strings.Contains(b, "Read-only") {
		t.Error("the sidebar does not say that the database is read-only")
	}

	pattern := func(method, path string) *http.Request {
		req := httptest.NewRequest(method, html.UnescapeString(path), nil)
		_, req.Pattern = a.srv.mux.Handler(req)
		return req
	}
	seen, kinds := map[string]bool{}, map[string]int{}
	var visit func(path, from string)
	visit = func(path, from string) {
		if seen[path] {
			return
		}
		seen[path] = true
		req := pattern("GET", path)
		if !readOnlyAllows(req) {
			t.Errorf("%s links to %s", from, path)
			return
		}
		kind := req.Pattern + req.URL.Query().Get("dialog")
		if kinds[kind]++; kinds[kind] > 30 {
			return
		}
		r, err := a.Get(a.url + html.UnescapeString(path))
		if err != nil {
			t.Fatal(err)
		}
		b := body(t, r)
		if r.StatusCode == http.StatusSeeOther {
			return
		}
		if r.StatusCode != http.StatusOK && r.StatusCode != http.StatusNoContent {
			t.Errorf("%s (from %s): %d", path, from, r.StatusCode)
		}
		for _, m := range dbFormRE.FindAllStringSubmatch(b, -1) {
			if req := pattern("POST", m[1]); req.Pattern != "" && !readOnlyAllows(req) { // no pattern: a search
				t.Errorf("%s has the form %s (%s)", path, m[1], req.Pattern)
			}
		}
		for _, m := range dbLinkRE.FindAllStringSubmatch(b, -1) {
			visit(m[1], path)
		}
	}
	for _, p := range []string{"keys", "requests", "certs", "templates", "crls", "trash", "audit", "options", "methods", "blocked", "inspect", "dh", "oid"} {
		visit("/db/sample/"+p, "the test")
	}
	for _, p := range []string{"GET /db/{name}/item/{id}", "GET /db/{name}/item/{id}/menu"} {
		if kinds[p] < 10 {
			t.Errorf("the walk saw %s only %d times", p, kinds[p])
		}
	}
	if l, _ := filepath.Glob(filepath.Join(a.srv.store.Dir, "*")); len(l) != 0 {
		t.Errorf("the data folder has %v", l)
	}
}

// TestReadOnlyRoutes: the lists name routes there are, and what changes
// something is refused.
func TestReadOnlyRoutes(t *testing.T) {
	a := newDesktop(t)
	fill := strings.NewReplacer("{name}", "sample", "{id}", "1", "{kind}", "cert", "{profile}", "tls-server")
	for _, m := range []map[string]bool{readOnlyForms, readOnlyNoPage} {
		for want := range m {
			method, path, _ := strings.Cut(want, " ")
			if _, p := a.srv.mux.Handler(httptest.NewRequest(method, fill.Replace(path), nil)); p != want {
				t.Errorf("%s is %q", want, p)
			}
		}
	}
	openReadOnly(t, a)
	for _, p := range []string{"delete", "import", "import/commit", "options/default_hash", "trash/empty", "trash/restore", "new/key", "new/cert",
		"item/1/rename", "item/1/delete", "item/1/revoke", "item/1/crl/now", "item/1/block", "methods/password", "methods/rekey", "methods/backup-code",
		"inspect/import", "blocked/1/unblock", "item/1/pgp/remove"} {
		r := a.post(t, "/db/sample/"+p, nil)
		if b := body(t, r); r.StatusCode != http.StatusForbidden || !strings.Contains(b, "read-only") {
			t.Errorf("%s: %d", p, r.StatusCode)
		}
	}
	for _, p := range []string{"new", "new/cert", "item/1/renew", "import"} {
		r, err := a.Get(a.url + "/db/sample/" + p)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusForbidden {
			t.Errorf("the page %s: %d", p, r.StatusCode)
		}
	}
	// A script gets an answer it can read.
	req, _ := http.NewRequest("POST", a.url+"/db/sample/delete", nil)
	req.Header.Set("X-CSRF-Token", a.csrf)
	req.Header.Set("Accept", "application/json")
	r, err := a.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if b := body(t, r); r.StatusCode != http.StatusForbidden || !strings.HasPrefix(b, `{"error":`) {
		t.Errorf("a script got %d %s", r.StatusCode, b)
	}
}

// TestReadOnlyUse: a database of OpenKCA's own format, opened read-only
// next to the one it is a copy of. It gives things out, and can be closed
// and opened again, also with the backup code.
func TestReadOnlyUse(t *testing.T) {
	a := newDesktop(t)
	a.create(t, "desk")
	code := codeRE.FindStringSubmatch(body(t, a.post(t, "/db/desk/methods/backup-code", url.Values{"approval": {a.approve(t, "desk", "database password", actBackupCode)}})))
	if code == nil {
		t.Fatal("no backup code")
	}
	a.post(t, "/db/desk/logout", nil)
	file := filepath.Join(a.srv.store.Dir, "desk"+store.ExtOKCA)
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if l := a.open(t, "desk.okca", data, false); l != "/?db=desk-1" {
		t.Fatalf("opening a file leads to %q", l)
	}
	if b := a.page(t, "/?db=desk-1"); !strings.Contains(b, "data-read-only") {
		t.Error("the dialog does not say that the database is read-only")
	}
	for range 2 {
		r := a.post(t, "/db/desk-1/login", url.Values{"password": {"database password"}})
		if l := r.Header.Get("Location"); l != "/db/desk-1/" {
			t.Fatalf("the password leads to %q", l)
		}
		a.saveTo = filepath.Join(t.TempDir(), "log.csv")
		if r := a.post(t, "/db/desk-1/audit/export", url.Values{"format": {"csv"}}); r.StatusCode != http.StatusNoContent {
			t.Errorf("the export answers %d", r.StatusCode)
		}
		if b, _ := os.ReadFile(a.saveTo); !bytes.Contains(b, []byte("database.create")) {
			t.Errorf("the exported log is %.100q", b)
		}
		// Private keys, after the password again.
		a.saveTo = filepath.Join(t.TempDir(), "all.pem")
		r = a.post(t, "/db/desk-1/dump", url.Values{"approval": {a.approve(t, "desk-1", "database password", actDump)},
			"password": {"another password"}, "password2": {"another password"}})
		if b, _ := os.ReadFile(a.saveTo); r.StatusCode != http.StatusNoContent || len(b) == 0 {
			t.Errorf("exporting everything: %d to %q, %d bytes", r.StatusCode, r.Header.Get("Location"), len(b))
		}
		a.post(t, "/db/desk-1/logout", nil)
	}
	// There is no access to restore.
	r := a.post(t, "/db/desk-1/login", url.Values{"method": {"backup_code"}, "code": {code[1]}})
	if l := r.Header.Get("Location"); l != "/db/desk-1/" {
		t.Errorf("the backup code leads to %q", l)
	}
	a.page(t, "/db/desk-1/certs")
	if after, _ := os.ReadFile(file); !bytes.Equal(after, data) {
		t.Error("the database in the data folder changed")
	}

	// What is no database stays out.
	if l := a.open(t, "x.xdb", []byte("no database"), false); !strings.Contains(l, "import.error.") {
		t.Errorf("a file that is none leads to %q", l)
	}
	infos, _ := a.srv.store.Scan(t.Context())
	var names []string
	for _, i := range infos {
		names = append(names, i.Name)
	}
	if !slices.Equal(names, []string{"desk", "desk-1"}) {
		t.Errorf("the databases are %v", names)
	}
}
