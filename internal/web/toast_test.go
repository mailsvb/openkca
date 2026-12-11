package web

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// Notices and errors are popups; a job's activity id travels from the
// form through the redirect to the result's popup.
func TestToasts(t *testing.T) {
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
		return body(t, r)
	}

	// The database is created with an activity: the redirect carries it.
	r := post("/", url.Values{"name": {"tt"}, "password": {"password1"}, "password2": {"password1"}, "activity": {"abc123def"}})
	loc := r.Header.Get("Location")
	if !strings.Contains(loc, "notice=created") || !strings.HasSuffix(loc, "&activity=abc123def") {
		t.Fatalf("create redirect: %d %s", r.StatusCode, loc)
	}
	b := get(loc)
	if !strings.Contains(b, `class="toast toast-success" role="status" data-toast data-level="success" data-activity="abc123def"`) ||
		!strings.Contains(b, "Database tt created.") {
		t.Fatalf("no success popup for the activity:\n%s", b)
	}
	if strings.Contains(b, `<p class="notice" role="status">`) {
		t.Fatal("the old notice banner is still shown")
	}

	// An invalid id is dropped.
	r = post("/", url.Values{"name": {"tu"}, "password": {"password1"}, "password2": {"password1"}, "activity": {"<x>"}})
	if loc := r.Header.Get("Location"); strings.Contains(loc, "activity") {
		t.Fatalf("invalid activity passed on: %s", loc)
	}

	// Warnings are yellow, errors red.
	post("/db/tt/login", url.Values{"password": {"password1"}})
	if b := get("/db/tt/methods?notice=codeused"); !strings.Contains(b, `class="toast toast-warning"`) {
		t.Fatal("no warning popup")
	}
	if b := get("/dh?error=dh.error.bits"); !strings.Contains(b, `class="toast toast-error" role="alert"`) {
		t.Fatal("no error popup")
	}

	// The DH job's popup asks for its state.
	status := func(id string) map[string]string {
		t.Helper()
		r, err := c.Get(ts.URL + "/dh/" + id + "/status")
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		var out map[string]string
		if err := json.NewDecoder(r.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if st := status("dhjob123"); st["state"] != "none" {
		t.Fatalf("status without a job: %v", st)
	}
	r = post("/dh", url.Values{"bits": {"1024"}, "activity": {"dhjob123"}})
	if loc := r.Header.Get("Location"); loc != "/dh?activity=dhjob123" {
		t.Fatalf("DH start redirect: %s", loc)
	}
	deadline := time.Now().Add(2 * time.Minute)
	for {
		st := status("dhjob123")
		if st["state"] == "success" {
			if st["link"] != "/dh/dhjob123/download" || st["msg"] == "" {
				t.Fatalf("DH done: %v", st)
			}
			break
		}
		if st["state"] != "running" || time.Now().After(deadline) {
			t.Fatalf("DH status: %v", st)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestWithActivity(t *testing.T) {
	for in, want := range map[string]string{
		"/db/x/certs":                 "/db/x/certs?activity=abcdef",
		"/db/x/item/1?notice=created": "/db/x/item/1?notice=created&activity=abcdef",
		"/x#frag":                     "/x?activity=abcdef#frag",
		"/x?a=1#frag":                 "/x?a=1&activity=abcdef#frag",
		"/x?activity=old":             "/x?activity=old",
	} {
		if got := withActivity(in, "abcdef"); got != want {
			t.Errorf("withActivity(%q) = %q, want %q", in, got, want)
		}
	}
}
