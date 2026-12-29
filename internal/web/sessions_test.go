package web

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestSafeNext(t *testing.T) {
	for next, ok := range map[string]bool{
		"/db/lab/certs":                 true,
		"/db/lab/certs?q=a%26b&f=1":     true,
		"/profile":                      true,
		"/?db=lab":                      true,
		"/?db=lab&next=%2Fdb%2Flab%2Fx": true,
		"":                              false,
		"/":                             false,
		"//evil.example/":               false,
		"/\\evil.example":               false,
		"/%2Fevil.example":              false,
		"https://evil.example/":         false,
		"javascript:alert(1)":           false,
		"/db/../login":                  false,
		"/login?next=/x":                false,
		"/logout":                       false,
		"/session/lock":                 false,
		"/x\r\nSet-Cookie: a=b":         false,
		"/" + strings.Repeat("a", 3000): false,
	} {
		if got := safeNext(next, "/"); (got == next && next != "") != ok {
			t.Errorf("%q: %q", next, got)
		}
	}
	if safeNext("/db/other/certs", "/db/lab/") != "" || safeNext("/db/lab/certs", "/db/lab/") == "" {
		t.Error("a page of another database")
	}
}

func TestDescribeAgent(t *testing.T) {
	for ua, want := range map[string][2]string{
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36":                   {"Chrome", "macOS"},
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15":                   {"Safari", "macOS"},
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36 Edg/150.0.0.0":           {"Edge", "Windows"},
		"Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1": {"Safari", "iOS"},
		"Mozilla/5.0 (X11; Linux x86_64; rv:150.0) Gecko/20100101 Firefox/150.0":                                                                  {"Firefox", "Linux"},
		"Mozilla/5.0 (Linux; Android 16; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Mobile Safari/537.36":                   {"Chrome", "Android"},
		"Go-http-client/2.0": {"", ""},
	} {
		if b, os := describeAgent(ua); b != want[0] || os != want[1] {
			t.Errorf("%s: %q %q", ua, b, os)
		}
	}
}

func TestShortDuration(t *testing.T) {
	for d, want := range map[time.Duration]string{12 * time.Hour: "12h", 30 * time.Minute: "30m", 90 * time.Minute: "1h30m",
		10 * time.Minute: "10m", 90 * time.Second: "1m30s"} {
		if got := shortDuration(d); got != want {
			t.Errorf("%v: %s", d, got)
		}
	}
}

// getState asks GET /session.
func getState(t *testing.T, c *http.Client, u string) sessionState {
	t.Helper()
	r, err := c.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	var st sessionState
	if err := json.Unmarshal([]byte(body(t, r)), &st); err != nil || r.StatusCode != http.StatusOK {
		t.Fatalf("%s: %d %v", u, r.StatusCode, err)
	}
	return st
}

func postJSONForm(t *testing.T, c *http.Client, u, csrf string, v url.Values) (int, map[string]any) {
	t.Helper()
	r, _ := http.NewRequest("POST", u, strings.NewReader(v.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Accept", "application/json")
	r.Header.Set("X-CSRF-Token", csrf)
	res, err := c.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]any{}
	json.Unmarshal([]byte(body(t, res)), &out)
	return res.StatusCode, out
}

// TestSessionCookie: over TLS the only cookie is bound to this host; it is
// new at every login, and the old one is worth nothing.
func TestSessionCookie(t *testing.T) {
	ts, _ := newTestServer(t)
	c := client(t, ts)
	signIn := func() *http.Cookie {
		t.Helper()
		r, err := c.PostForm(ts.URL+"/login", url.Values{"username": {"admin"}, "password": {serverPassword}})
		if err != nil || len(r.Cookies()) != 1 {
			t.Fatalf("login: %v %v", err, r.Cookies())
		}
		return r.Cookies()[0]
	}
	a := signIn()
	if a.Name != "__Host-okca" || a.Path != "/" || a.Domain != "" || !a.Secure || !a.HttpOnly || a.SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie %+v", a)
	}
	b := signIn()
	for _, tc := range []struct {
		name, value string
		in          bool
	}{{"__Host-okca", b.Value, true}, {"__Host-okca", a.Value, false}, {"okca_auth", b.Value, false}} {
		r, _ := http.NewRequest("GET", ts.URL+"/session", nil)
		r.AddCookie(&http.Cookie{Name: tc.name, Value: tc.value})
		res, err := (&http.Client{Transport: c.Transport}).Do(r)
		if err != nil {
			t.Fatal(err)
		}
		if in := strings.Contains(body(t, res), `"signed_in":true`); in != tc.in {
			t.Errorf("%+v: signed in %v", tc, in)
		}
	}
}

// TestSessionState: what the browser learns about its session, how it
// extends and locks it, and how it signs in again over a page.
func TestSessionState(t *testing.T) {
	ts, srv := newTestServer(t)
	if st := getState(t, client(t, ts), ts.URL+"/session"); st.SignedIn || st.CSRF != "" {
		t.Fatalf("signed out: %+v", st)
	}
	c, csrf, form := loginBrowser(t, ts)
	form("/", url.Values{"name": {"wa"}, "password": {"password1"}, "password2": {"password1"}})
	state := func() sessionState { return getState(t, c, ts.URL+"/session?db=wa") }
	if st := state(); !st.SignedIn || st.CSRF != csrf || st.DBOpen || st.Limit != "idle" || st.Warn != 120 || st.Left < 1790 {
		t.Fatalf("signed in: %+v", st)
	}
	form("/db/wa/login", url.Values{"password": {"password1"}})
	if st := state(); !st.DBOpen {
		t.Fatalf("database open: %+v", st)
	}
	r, _ := c.Get(ts.URL + "/db/wa/keys")
	if p := body(t, r); !strings.Contains(p, `id="session"`) || !strings.Contains(p, `data-db="wa"`) || !strings.Contains(p, `data-session-step="db"`) {
		t.Fatal("no session dialog on the page")
	}

	// Asking does not extend it, the button does.
	time.Sleep(2100 * time.Millisecond)
	if st := state(); st.Left > 1798 {
		t.Fatalf("asking extended the session: %+v", st)
	}
	if code, out := postJSONForm(t, c, ts.URL+"/session/extend?db=wa", csrf, nil); code != http.StatusOK || out["left"].(float64) < 1799 || out["db_open"] != true {
		t.Fatalf("extend: %d %v", code, out)
	}
	if code, _ := postJSONForm(t, c, ts.URL+"/session/extend", "wrong", nil); code != http.StatusForbidden {
		t.Fatalf("extend without the token: %d", code)
	}

	// Locked: the database is closed at once.
	ds := srv.dbs.Look(srv.auth.List()[0].ID, "wa")
	if code, out := postJSONForm(t, c, ts.URL+"/session/lock", csrf, nil); code != http.StatusOK || out["signed_in"] != false {
		t.Fatalf("lock: %d %v", code, out)
	}
	if ds.Keyring() != nil || state().SignedIn {
		t.Fatal("locking left something open")
	}

	// Requests of the page while signed out.
	if code, out := postJSONForm(t, c, ts.URL+"/db/wa/export", csrf, nil); code != http.StatusUnauthorized || out["error"] == nil {
		t.Fatalf("script: %d %v", code, out)
	}
	req, _ := http.NewRequest("GET", ts.URL+"/db/wa/keys", nil)
	req.Header.Set("HX-Request", "true")
	if r, _ := c.Do(req); r.StatusCode != http.StatusUnauthorized || r.Header.Get("HX-Redirect") != "/login" {
		t.Fatalf("htmx: %d", r.StatusCode)
	}
	if r := form("/db/wa/new/key", url.Values{"name": {"k"}}); r.StatusCode != http.StatusUnauthorized || !strings.Contains(body(t, r), "nothing was changed") {
		t.Fatalf("form without the script: %d", r.StatusCode)
	}

	// Sign in again, then open the database, without leaving the page.
	if code, out := postJSONForm(t, c, ts.URL+"/login", "", url.Values{"username": {"admin"}, "password": {"wrong"}}); code != http.StatusUnauthorized || out["error"] != "Wrong username or password." {
		t.Fatalf("wrong password: %d %v", code, out)
	}
	if code, _ := postJSONForm(t, c, ts.URL+"/login", "", url.Values{"username": {"admin"}, "password": {serverPassword}}); code != http.StatusOK {
		t.Fatalf("sign in: %d", code)
	}
	st := state()
	if !st.SignedIn || st.DBOpen || st.CSRF == csrf {
		t.Fatalf("signed in again: %+v", st)
	}
	if code, out := postJSONForm(t, c, ts.URL+"/db/wa/login", st.CSRF, url.Values{"password": {"wrong"}}); code != http.StatusUnprocessableEntity || out["error"] == nil {
		t.Fatalf("wrong database password: %d %v", code, out)
	}
	if code, _ := postJSONForm(t, c, ts.URL+"/db/wa/login", st.CSRF, url.Values{"password": {"password1"}}); code != http.StatusOK || !state().DBOpen {
		t.Fatalf("open again: %d", code)
	}
}

// TestSessionLimits: near the maximum duration using the session does not
// help, and a database that was not used closes on its own.
func TestSessionLimits(t *testing.T) {
	ts, srv := newTestServer(t, func(c *Config) { c.MaxSession = 10 * time.Minute })
	c, csrf, form := loginBrowser(t, ts)
	if _, out := postJSONForm(t, c, ts.URL+"/session/extend", csrf, nil); out["limit"] != "max" || out["left"].(float64) > 600 {
		t.Fatalf("maximum duration: %v", out)
	}
	form("/", url.Values{"name": {"wa"}, "password": {"password1"}, "password2": {"password1"}})
	form("/db/wa/login", url.Values{"password": {"password1"}})
	srv.dbs.Idle = 5 * time.Minute
	if st := getState(t, c, ts.URL+"/session?db=wa"); st.Limit != "db" || st.Left > 300 {
		t.Fatalf("idle database: %+v", st)
	}
}

// TestReturnToPage: signing in and opening a database lead back to the page
// the user wanted.
func TestReturnToPage(t *testing.T) {
	ts, _ := newWebAuthnServer(t)
	c, csrf, form := loginBrowser(t, ts)
	mac := newSoftKey(true, false)
	addServerPasskey(t, ts.URL, c, csrf, mac, "Mac", serverPassword)
	form("/", url.Values{"name": {"wa"}, "password": {"password1"}, "password2": {"password1"}})
	form("/logout", url.Values{})

	b := browser(ts)
	r, _ := b.Get(ts.URL + "/db/wa/certs?q=x&notice=created")
	want := "/login?next=" + url.QueryEscape("/db/wa/certs?q=x")
	if loc(r) != want {
		t.Fatalf("signed out: %s", loc(r))
	}
	r, _ = b.Get(ts.URL + want)
	if p := body(t, r); !strings.Contains(p, `name="next" value="/db/wa/certs?q=x"`) || !strings.Contains(p, `data-next="/db/wa/certs?q=x"`) {
		t.Fatal("the login page forgets the page")
	}
	r, _ = b.PostForm(ts.URL+"/login", url.Values{"username": {"admin"}, "password": {"wrong"}, "next": {"/db/wa/certs?q=x"}})
	if !strings.Contains(body(t, r), `name="next" value="/db/wa/certs?q=x"`) {
		t.Fatal("a wrong password forgets the page")
	}
	r, _ = b.PostForm(ts.URL+"/login", url.Values{"username": {"admin"}, "password": {serverPassword}, "next": {"/db/wa/certs?q=x"}})
	if loc(r) != "/db/wa/certs?q=x" {
		t.Fatalf("after signing in: %s", loc(r))
	}
	r, _ = b.Get(ts.URL + "/db/wa/certs?q=x")
	want = "/?db=wa&next=" + url.QueryEscape("/db/wa/certs?q=x")
	if loc(r) != want {
		t.Fatalf("closed database: %s", loc(r))
	}
	r, _ = b.Get(ts.URL + want)
	page := body(t, r)
	if !strings.Contains(page, `name="next" value="/db/wa/certs?q=x"`) {
		t.Fatal("the database's dialog forgets the page")
	}
	bcsrf := csrfRE.FindStringSubmatch(page)[1]
	r, _ = b.PostForm(ts.URL+"/db/wa/login", url.Values{"csrf": {bcsrf}, "password": {"wrong"}, "next": {"/db/wa/certs?q=x"}})
	if !strings.Contains(loc(r), "next=") {
		t.Fatalf("a wrong database password forgets the page: %s", loc(r))
	}
	r, _ = b.PostForm(ts.URL+"/db/wa/login", url.Values{"csrf": {bcsrf}, "password": {"password1"}, "next": {"/db/wa/certs?q=x"}})
	if loc(r) != "/db/wa/certs?q=x" {
		t.Fatalf("after opening the database: %s", loc(r))
	}
	r, _ = b.PostForm(ts.URL+"/login", url.Values{"username": {"admin"}, "password": {serverPassword}, "next": {"//evil.example"}})
	if loc(r) != "/" {
		t.Fatalf("another website: %s", loc(r))
	}

	// With a passkey.
	p := browser(ts)
	_, _, raw := postJSON(t, p, ts.URL+"/login/passkey/begin", "", "", nil)
	if st, out, _ := postJSON(t, p, ts.URL+"/login/passkey/finish?next="+url.QueryEscape("/db/wa/keys"), "", "application/json", mac.get(t, raw)); st != http.StatusOK || out["redirect"] != "/db/wa/keys" {
		t.Fatalf("passkey: %d %v", st, out)
	}
}

// TestSessionsPage lists the browsers, ends one, then all others.
func TestSessionsPage(t *testing.T) {
	ts, srv := newTestServer(t)
	c, _, form := loginBrowser(t, ts)
	form("/", url.Values{"name": {"wa"}, "password": {"password1"}, "password2": {"password1"}})
	others := []*http.Client{}
	for i := range 3 {
		o, _, oform := loginBrowser(t, ts)
		if i == 0 {
			oform("/db/wa/login", url.Values{"password": {"password1"}})
		}
		others = append(others, o)
	}
	r, _ := c.Get(ts.URL + "/profile")
	page := body(t, r)
	if strings.Count(page, "<tr data-current") != 1 || strings.Count(page, "/end\"") != 3 || !strings.Contains(page, ">wa</td>") || !strings.Contains(page, "after 30m") {
		t.Fatalf("sessions page: %d", r.StatusCode)
	}
	var id, cur string
	for _, i := range srv.auth.List() {
		if len(srv.dbs.OpenDatabases(i.ID)) > 0 {
			id = i.ID
		}
	}
	ck, _ := url.Parse(ts.URL)
	for _, k := range c.Jar.Cookies(ck) {
		cur = srv.auth.Look(k.Value).ID
		if strings.Contains(page, k.Value) {
			t.Fatal("the page shows a session token")
		}
	}
	form("/sessions/"+cur+"/end", url.Values{})
	form("/sessions/"+id+"/end", url.Values{})
	if signedIn(t, ts.URL, others[0]) || !signedIn(t, ts.URL, others[1]) || !signedIn(t, ts.URL, c) || len(srv.dbs.OpenDatabases(id)) != 0 {
		t.Fatal("ended the wrong session")
	}
	form("/sessions/end-others", url.Values{})
	if n := len(srv.auth.List()); n != 1 || !signedIn(t, ts.URL, c) {
		t.Fatalf("%d sessions left", n)
	}
}
