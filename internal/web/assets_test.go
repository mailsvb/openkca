package web

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
)

// Pages link the static files by content hash: an updated file gets a new
// URL, so no cache can serve its old version with a new page.
func TestAssetURLs(t *testing.T) {
	ts, _ := newTestServer(t)
	c := client(t, ts)
	r, err := c.Get(ts.URL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	page := body(t, r)
	for _, f := range []string{"style.css", "app.js", "theme.js", "htmx.min.js", "logo.svg"} {
		if !strings.Contains(page, `"/static/`+f+`?v=`+assetHashes[f]+`"`) {
			t.Errorf("%s not linked by its hash", f)
		}
	}
	if regexp.MustCompile(`/static/[^"]+\.(css|js)"`).MatchString(page) {
		t.Error("an unversioned stylesheet or script link is left")
	}
}

// Every asset the templates name exists, so none falls back to a bare URL.
func TestAssetNamesExist(t *testing.T) {
	re := regexp.MustCompile(`\{\{asset "([^"]+)"\}\}`)
	files, err := templateFS.ReadDir("templates")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		b, _ := templateFS.ReadFile("templates/" + f.Name())
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			if _, ok := assetHashes[m[1]]; !ok {
				t.Errorf("%s: unknown asset %q", f.Name(), m[1])
			}
		}
	}
}

func TestStaticCaching(t *testing.T) {
	ts, _ := newTestServer(t)
	c := client(t, ts)
	hash := assetHashes["style.css"]
	get := func(query string, hdr ...string) *http.Response {
		t.Helper()
		req, _ := http.NewRequest("GET", ts.URL+"/static/style.css"+query, nil)
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		r, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r
	}
	for _, tc := range []struct{ query, cache string }{
		{"?v=" + hash, "public, max-age=31536000, immutable"},
		{"", "no-cache"},
		{"?v=0123456789", "no-cache"},
	} {
		r := get(tc.query)
		if r.StatusCode != http.StatusOK {
			t.Errorf("%q: status %d", tc.query, r.StatusCode)
		}
		if got := r.Header.Get("Cache-Control"); got != tc.cache {
			t.Errorf("%q: Cache-Control %q, want %q", tc.query, got, tc.cache)
		}
		if got := r.Header.Get("ETag"); got != `"`+hash+`"` {
			t.Errorf("%q: ETag %q", tc.query, got)
		}
	}
	if r := get("", "If-None-Match", `"`+hash+`"`); r.StatusCode != http.StatusNotModified {
		t.Errorf("revalidation: status %d, want 304", r.StatusCode)
	}
}
