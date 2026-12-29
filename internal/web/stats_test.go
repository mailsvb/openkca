package web

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/store"
)

func TestNewDatabaseScreen(t *testing.T) {
	ts, _ := newTestServer(t)
	c := client(t, ts)
	csrf := login(t, ts, c)
	for path, want := range map[string]string{"/new": `href="/new/create"`, "/new/create": `name="password2"`,
		"/new/import": `name="file"`} {
		r, _ := c.Get(ts.URL + path)
		if b := body(t, r); r.StatusCode != http.StatusOK || !strings.Contains(b, want) {
			t.Fatalf("%s: %d, no %s", path, r.StatusCode, want)
		}
	}
	if r, _ := c.Get(ts.URL + "/new/other"); r.StatusCode != http.StatusNotFound {
		t.Fatalf("/new/other: %d", r.StatusCode)
	}
	// The dashboard has no forms any more; the sidebar's + leads here.
	r, _ := c.Get(ts.URL + "/")
	if b := body(t, r); strings.Contains(b, `name="password2"`) || !strings.Contains(b, `class="nav-add" href="/new"`) {
		t.Fatal("dashboard: create form still there or no link to /new")
	}
	// Errors go back to the form, with the message shown there.
	r, _ = c.PostForm(ts.URL+"/", url.Values{"name": {"x"}, "password": {"password1"}, "password2": {"password2"}, "csrf": {csrf}})
	loc := r.Header.Get("Location")
	if !strings.HasPrefix(loc, "/new/create?error=create.error.mismatch") {
		t.Fatalf("mismatch: %s", loc)
	}
	r, _ = c.Get(ts.URL + loc)
	if b := body(t, r); !strings.Contains(b, `role="alert"`) {
		t.Fatal("no error on the create form")
	}
	// Another page's error is not shown.
	r, _ = c.Get(ts.URL + "/new/import?error=create.error.mismatch")
	if b := body(t, r); strings.Contains(b, `class="error" role="alert"`) {
		t.Fatal("create error shown on the import form")
	}
}

// TestSidebar checks what the sidebar says without any database, and that
// its tools have no heading but a name each while it is collapsed.
func TestSidebar(t *testing.T) {
	const emptyText, emptyIcon = `class="nav-empty"`, `class="nav-empty-icon" role="img" title="There are no databases`
	ts, _ := newTestServer(t)
	c := client(t, ts)
	login(t, ts, c)
	r, _ := c.Get(ts.URL + "/")
	b := body(t, r)
	if strings.Contains(b, emptyText) || strings.Contains(b, emptyIcon) {
		t.Error("the sidebar says there are no databases although there are")
	}
	if strings.Contains(b, "<span>Tools</span>") || !strings.Contains(b, `class="nav-tools" aria-label="Tools"`) {
		t.Error("the tools have a visible heading, or no label")
	}
	for _, want := range []string{`title="OID resolver"`, `title="DH parameters"`, `title="Inspector"`} {
		if !strings.Contains(b, want) {
			t.Errorf("the tools lack %s", want)
		}
	}

	empty, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ts, _ = newTestServer(t, func(cfg *Config) { cfg.Store = empty })
	c = client(t, ts)
	if r, err = c.PostForm(ts.URL+"/login", url.Values{"username": {"admin"}, "password": {serverPassword}}); err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	r, _ = c.Get(ts.URL + "/")
	if b := body(t, r); !strings.Contains(b, emptyText) || !strings.Contains(b, emptyIcon) {
		t.Error("the sidebar lacks the text or the icon for no databases")
	}
}

func TestToolsInsideDatabase(t *testing.T) {
	ts, _ := newTestServer(t)
	c := client(t, ts)
	csrf := login(t, ts, c)
	c.PostForm(ts.URL+"/", url.Values{"name": {"tools"}, "password": {"password1"}, "password2": {"password1"}, "csrf": {csrf}})
	// Without a session the database's tools send to its password dialog.
	r, _ := c.Get(ts.URL + "/db/tools/oid")
	if r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != "/?db=tools&next=%2Fdb%2Ftools%2Foid" {
		t.Fatalf("closed database: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	c.PostForm(ts.URL+"/db/tools/login", url.Values{"password": {"password1"}, "csrf": {csrf}})
	for _, path := range []string{"/db/tools/oid?q=2.5.29.17", "/db/tools/dh"} {
		r, _ = c.Get(ts.URL + path)
		b := body(t, r)
		if r.StatusCode != http.StatusOK || !strings.Contains(b, `action="/db/tools/logout"`) {
			t.Fatalf("%s: %d, the database is not in the sidebar", path, r.StatusCode)
		}
		if !strings.Contains(b, `href="/db/tools/oid"`) || !strings.Contains(b, `href="/db/tools/dh"`) {
			t.Fatalf("%s: the tool links leave the database", path)
		}
	}
	r, _ = c.Get(ts.URL + "/db/tools/oid?q=2.5.29.17")
	if b := body(t, r); !strings.Contains(b, "subjectAltName") || !strings.Contains(b, `action="/db/tools/oid"`) {
		t.Fatal("OID resolver inside the database")
	}
	r, _ = c.PostForm(ts.URL+"/db/tools/dh", url.Values{"bits": {"1"}, "csrf": {csrf}})
	if loc := r.Header.Get("Location"); loc != "/db/tools/dh?dialog=create&error=dh.error.bits" {
		t.Fatalf("dh error: %s", loc)
	}
	// Outside a database the tools stay where they were.
	r, _ = c.Get(ts.URL + "/oid")
	b := body(t, r)
	if !strings.Contains(b, `href="/oid"`) || strings.Contains(b, `action="/db/tools/logout"`) {
		t.Fatal("/oid outside the database")
	}
	// Without a search the resolver lists every OID it knows.
	if !strings.Contains(b, "subjectAltName") || !strings.Contains(b, "serverAuth") || !strings.Contains(b, `id="tbl-oid"`) {
		t.Fatal("the OID resolver does not list all OIDs")
	}
	// Like the other tools, the title is only in the top bar.
	if !strings.Contains(b, `<h1 class="sr-only">OID resolver</h1>`) {
		t.Fatal("the OID resolver shows its title twice")
	}
	r, _ = c.Get(ts.URL + "/oid?kind=policy")
	if b := body(t, r); !strings.Contains(b, "2.23.140.1.2.1") || strings.Contains(b, "subjectAltName") {
		t.Fatal("the policy filter of the OID resolver")
	}
	r, _ = c.Get(ts.URL + "/oid?kind=curve")
	if b := body(t, r); strings.Contains(b, "subjectAltName") || !strings.Contains(b, "prime256v1") {
		t.Fatal("the kind filter of the OID resolver")
	}
	req, _ := http.NewRequest("GET", ts.URL+"/oid?q=1.3.6.1.5.5.7.3.*", nil)
	req.Header.Set("HX-Request", "true")
	req.Header.Set("HX-Target", "rows")
	r, _ = c.Do(req)
	if b := body(t, r); strings.Contains(b, "<h1") || !strings.Contains(b, "serverAuth") || strings.Contains(b, "subjectAltName") {
		t.Fatalf("the OID rows fragment: %s", b)
	}
}

func TestCertStats(t *testing.T) {
	ts, srv := newTestServer(t)
	c := client(t, ts)
	csrf := login(t, ts, c)
	// The XCA fixtures are not counted until they are converted.
	st := srv.readStats(context.Background(), time.Now()).view(allDBs)
	if st.Total != 0 || st.Databases != 0 || len(st.Skipped) != 3 {
		t.Fatalf("before: %+v", st)
	}
	c.PostForm(ts.URL+"/db/sample.xdb/login", url.Values{"password": {"secret"}, "csrf": {csrf}})
	finishConversion(t, ts, c, "sample.xdb")
	// Read through the open handle, and again once it is closed (read only,
	// without the lock: the database still opens afterwards).
	open := srv.readStats(context.Background(), time.Now()).view(allDBs)
	srv.dbs.CloseAll()
	closed := srv.readStats(context.Background(), time.Now()).view(allDBs)
	for _, st := range []*certStats{open, closed} {
		if st.Databases != 1 || st.Total == 0 || slices.Contains(st.Skipped, "sample") {
			t.Fatalf("after: %+v", st)
		}
		n := 0
		for _, s := range st.Status {
			n += s.N
		}
		k := 0
		for _, s := range st.KeyTypes {
			k += s.N
		}
		if n != st.Total || k != st.Total {
			t.Fatalf("slices do not add up: %d status, %d key types, %d total", n, k, st.Total)
		}
	}
	if open.Total != closed.Total {
		t.Fatalf("open %d, closed %d certificates", open.Total, closed.Total)
	}
	h, err := srv.store.Acquire(context.Background(), "sample")
	if err != nil {
		t.Fatalf("acquire after reading: %v", err)
	}
	h.Release()
	// Far in the future every certificate with an end date has expired.
	late := srv.readStats(context.Background(), time.Now().AddDate(500, 0, 0)).view(allDBs)
	for _, s := range late.Status {
		if s.Key == "valid" || s.Key == "expiring" {
			t.Fatalf("in 500 years: %+v", late.Status)
		}
	}

	// The refresh button returns the panel; the dashboard shows it.
	c2 := client(t, ts)
	csrf2 := login(t, ts, c2)
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/stats/refresh", nil)
	req.Header.Set("HX-Request", "true")
	req.Header.Set("X-CSRF-Token", csrf2)
	r, _ := c2.Do(req)
	if b := body(t, r); r.StatusCode != http.StatusOK || !strings.HasPrefix(strings.TrimSpace(b), `<section class="panel certstats"`) ||
		!strings.Contains(b, "pie-valid") && !strings.Contains(b, "pie-expired") {
		t.Fatalf("refresh: %d %s", r.StatusCode, b)
	}
	r, _ = c2.Get(ts.URL + "/")
	if b := body(t, r); !strings.Contains(b, `class="donut"`) {
		t.Fatal("no charts on the dashboard")
	}
}

func TestLayout(t *testing.T) {
	sl := []pieSlice{{N: 3}, {N: 1}}
	layout(sl, 4)
	if sl[0].Pct != "75%" || sl[1].Pct != "25%" || sl[0].Offset != "25.000" || sl[1].Offset != "-50.000" {
		t.Fatalf("%+v", sl)
	}
	one := []pieSlice{{N: 2}}
	layout(one, 2)
	if one[0].Dash != "100.000 0.000" {
		t.Fatalf("%+v", one)
	}
}

// allDBs is what the administrator's start page covers.
func allDBs(string) bool { return true }
