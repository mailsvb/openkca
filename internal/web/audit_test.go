package web

import (
	"context"
	"database/sql"
	"encoding/csv"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/mailsvb/openkca/internal/audit"
)

func TestAuditPages(t *testing.T) {
	dir := t.TempDir()
	events, err := audit.OpenServer(context.Background(), dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer events.Close()
	ts, srv := newTestServer(t, func(c *Config) { c.Audit = events })
	c := client(t, ts)
	if r, _ := c.PostForm(ts.URL+"/login", url.Values{"username": {"admin"}, "password": {"not it"}}); r.StatusCode == http.StatusSeeOther {
		t.Fatal("wrong password accepted")
	}
	csrf := login(t, ts, c)
	post := func(path string, v url.Values) *http.Response {
		t.Helper()
		if v == nil {
			v = url.Values{}
		}
		v.Set("csrf", csrf)
		r, err := c.PostForm(ts.URL+path, v)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	untranslated := regexp.MustCompile(`\[[a-z]+\.[a-z_.]+\]|%!`)
	page := func(r *http.Response, wants ...string) string {
		t.Helper()
		b := body(t, r)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("status %d", r.StatusCode)
		}
		if m := untranslated.FindString(b); m != "" {
			t.Fatalf("untranslated or malformed text %s", m)
		}
		for _, w := range wants {
			if !strings.Contains(b, w) {
				t.Errorf("the page lacks %q", w)
			}
		}
		return b
	}
	get := func(path string, wants ...string) string {
		t.Helper()
		r, err := c.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		return page(r, wants...)
	}
	rows := func(b string) int { return strings.Count(b, `<td class="nowrap"`) }

	// The server's own log.
	post("/", url.Values{"name": {"a1"}, "password": {"password1"}, "password2": {"password1"}})
	b := get("/events", "Sign-in failed", "Signed in", "Database created", "127.0.0.1", "unknown")
	if n := rows(b); n != 3 {
		t.Errorf("%d server events", n)
	}
	if n := rows(get("/events?outcome=failure")); n != 1 {
		t.Errorf("%d failures", n)
	}
	page(post("/events/verify", nil), "The log is intact: 3 entries", "Audit log checked")

	// A database's log.
	post("/db/a1/login", url.Values{"password": {"wrong password"}})
	post("/db/a1/login", url.Values{"password": {"password1"}})
	post("/db/a1/new/key", url.Values{"name": {"signer"}, "type": {"EC:P-256"}})
	b = get("/db/a1/audit", "Wrong database password", "Database opened", "Key generated", "Audit log sealed", ">password<")
	all := rows(b)
	for q, want := range map[string]int{
		"category=keys": 1, "outcome=failure": 1, "q=signer": 1, "from=2020-01-01&to=2020-01-02": 0, "from=2020-01-01": all,
		"category=nonsense": all, "from=garbage": all, "category=access&outcome=success": 1,
	} {
		if n := rows(get("/db/a1/audit?" + q)); n != want {
			t.Errorf("%s: %d rows, want %d", q, n, want)
		}
	}
	page(post("/db/a1/audit/verify", nil), "The log is intact", "are sealed with a key")

	// Exports honour the filter and are recorded.
	r := post("/db/a1/audit/export", url.Values{"format": {"csv"}, "category": {"keys"}})
	if cd := r.Header.Get("Content-Disposition"); !strings.Contains(cd, "a1-audit-") || !strings.Contains(cd, ".csv") {
		t.Errorf("disposition %q", cd)
	}
	recs, err := csv.NewReader(strings.NewReader(body(t, r))).ReadAll()
	if err != nil || len(recs) != 2 || recs[1][3] != "key.generate" {
		t.Errorf("csv %v %v", recs, err)
	}
	r = post("/db/a1/audit/export", url.Values{"format": {"jsonl"}})
	if n := strings.Count(body(t, r), "\n"); n != all+3 { // the check and both exports
		t.Errorf("%d lines, want %d", n, all+3)
	}
	r = post("/events/export", url.Values{"format": {"jsonl"}})
	if b := body(t, r); !strings.Contains(b, `"log":"(server)"`) {
		t.Errorf("server export %q", b)
	}
	if r, _ := c.PostForm(ts.URL+"/db/a1/audit/export", url.Values{"format": {"csv"}}); r.StatusCode != http.StatusForbidden {
		t.Errorf("export without a CSRF token: %d", r.StatusCode)
	}

	// A changed entry shows.
	h, err := srv.store.Acquire(context.Background(), "a1")
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{"DROP TRIGGER audit_no_update", "UPDATE audit SET actor='someone' WHERE action='key.generate'"} {
		if _, err := h.DB.SQL.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	h.Release()
	page(post("/db/a1/audit/verify", nil), "The log is not intact", "was changed")

	// Not signed in: nothing to see.
	post("/logout", nil)
	if r, _ := c.Get(ts.URL + "/events"); r.StatusCode != http.StatusSeeOther {
		t.Errorf("signed out: %d", r.StatusCode)
	}

	// A login that cannot be recorded does not happen.
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, audit.ServerFile))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TRIGGER full BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT, 'disk full'); END`); err != nil {
		t.Fatal(err)
	}
	r, _ = c.PostForm(ts.URL+"/login", url.Values{"username": {"admin"}, "password": {serverPassword}})
	if b := body(t, r); r.StatusCode != http.StatusInternalServerError || !strings.Contains(b, "could not be recorded") {
		t.Errorf("login without a record: %d", r.StatusCode)
	}
	if r, _ := c.Get(ts.URL + "/events"); r.StatusCode != http.StatusSeeOther {
		t.Error("signed in without a record")
	}
	if _, err := os.Stat(filepath.Join(dir, audit.ServerFile)); err != nil {
		t.Fatal(err)
	}
}
