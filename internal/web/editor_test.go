package web

import (
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// TestSANRows checks that alternative names survive the way from the
// stored list into rows and back from the form.
func TestSANRows(t *testing.T) {
	sr := newSANRows("DNS:copycn, IP:192.0.2.1, dns:a.example.org, DNS:b.example.org, email:move, dirName:x")
	if !sr.CopyCN || !sr.CopyEmail {
		t.Errorf("copy switches not set: %+v", sr)
	}
	want := []string{"IP:192.0.2.1", "DNS:a.example.org", "DNS:b.example.org", "dirName:x", "dirName:"}
	if len(sr.Rows) != len(want) {
		t.Fatalf("rows = %+v", sr.Rows)
	}
	v := url.Values{"sancopycn": {"1"}}
	for i, r := range sr.Rows {
		if got := r.Name + ":" + r.Value; got != want[i] {
			t.Errorf("row %d = %q, want %q", i, got, want[i])
		}
		v.Set("san."+string(rune('0'+i))+".type", r.Name)
		v.Set("san."+string(rune('0'+i))+".val", r.Value)
	}
	if sr.Types[len(sr.Types)-1].Name != "dirName" {
		t.Error("an unknown type is not offered")
	}
	if e := newSANRows("").Rows; len(e) != 1 || e[0].Name != "DNS" || e[0].Value != "" {
		t.Errorf("empty list rows = %+v", e)
	}
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(v.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if got := parseSANRows(r); got != "DNS:copycn, IP:192.0.2.1, DNS:a.example.org, DNS:b.example.org, dirName:x" {
		t.Errorf("parsed = %q", got)
	}
}

// TestEditorSANAndFolds issues a certificate from SAN rows and checks that
// the expert switch leaves the folded sections as they were.
func TestEditorSANAndFolds(t *testing.T) {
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
	post("/", url.Values{"name": {"ed"}, "password": {"password1"}, "password2": {"password1"}})
	post("/db/ed/login", url.Values{"password": {"password1"}})

	r := post("/db/ed/new/cert", url.Values{"action": {"create"}, "keymode": {"new"}, "newkey": {"EC:P-256"}, "signer": {"self"},
		"subj.0.key": {"CN"}, "subj.0.val": {"host.example.org"}, "sancopycn": {"1"},
		"san.0.type": {"DNS"}, "san.0.val": {"a.example.org"}, "san.1.type": {"DNS"}, "san.1.val": {"b.example.org"},
		"san.2.type": {"IP"}, "san.2.val": {"192.0.2.7"}, "notbefore": {"2026-06-01T12:00"}, "validn": {"30"}, "validunit": {"d"}})
	loc := r.Header.Get("Location")
	if !strings.Contains(loc, "/item/") {
		t.Fatalf("not created: %d %s", r.StatusCode, body(t, r))
	}
	g, err := c.Get(ts.URL + strings.Split(loc, "?")[0])
	if err != nil {
		t.Fatal(err)
	}
	item := html.UnescapeString(body(t, g))
	for _, want := range []string{"DNS:host.example.org", "DNS:a.example.org", "DNS:b.example.org", "IP:192.0.2.7"} {
		if !strings.Contains(item, want) {
			t.Errorf("certificate lacks %q", want)
		}
	}

	// Extensions open, Key folded: switching expert mode either way keeps
	// both, in every kind of editor.
	for _, kind := range []string{"cert", "request", "template"} {
		for _, action := range []string{"expert-on", "expert-off"} {
			r = post("/db/ed/new/"+kind, url.Values{"action": {action}, "fold.ext": {"1"}, "fold.key": {"0"}, "fold.validity": {"1"}})
			ed := body(t, r)
			if !strings.Contains(ed, `data-fold="ext" open`) || strings.Contains(ed, `data-fold="key" open`) ||
				kind != "request" && !strings.Contains(ed, `data-fold="validity" open`) || strings.Contains(ed, `data-fold="ext" open hidden`) {
				t.Errorf("%s %s changed the folded sections", kind, action)
			}
		}
	}
	// A fresh form, not in expert mode, starts folded.
	g, err = c.Get(ts.URL + "/db/ed/new/cert")
	if err != nil {
		t.Fatal(err)
	}
	if ed := body(t, g); strings.Contains(ed, `data-fold="ext" open`) || !strings.Contains(ed, `id="help-subject"`) {
		t.Error("a fresh form is not folded or lacks the section help")
	}
}

// TestEditorValiditySwitches draws the dates with the times midnight
// issues with, and keeps the period when a form leaves it out (no
// well-defined expiration disables those fields).
func TestEditorValiditySwitches(t *testing.T) {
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
	post("/", url.Values{"name": {"ed"}, "password": {"password1"}, "password2": {"password1"}})
	post("/db/ed/login", url.Values{"password": {"password1"}})

	ed := body(t, post("/db/ed/new/cert", url.Values{"action": {"expert-on"}, "midnight": {"1"},
		"notbefore": {"2026-06-01T12:34"}, "notafter": {"2026-07-01T08:00"}, "validn": {"30"}, "validunit": {"d"}}))
	for _, want := range []string{`value="2026-06-01T00:00"`, `value="2026-07-01T23:59:59"`, `data-midnight-switch checked`} {
		if !strings.Contains(ed, want) {
			t.Errorf("midnight: page lacks %s", want)
		}
	}
	ed = body(t, post("/db/ed/new/cert", url.Values{"action": {"expert-on"},
		"notbefore": {"2026-06-01T12:34"}, "validn": {"30"}, "validunit": {"d"}}))
	if !strings.Contains(ed, `value="2026-06-01T12:34"`) {
		t.Error("without midnight the time changed")
	}
	ed = body(t, post("/db/ed/new/template", url.Values{"action": {"expert-on"}, "noexpiry": {"1"}}))
	if !strings.Contains(ed, `name="validn" value="365"`) || !strings.Contains(ed, `<option value="d" selected>`) {
		t.Error("a form without the period did not keep the default period")
	}
}
