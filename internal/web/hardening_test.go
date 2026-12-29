package web

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/audit"
	"github.com/mailsvb/openkca/internal/auth"
	"github.com/mailsvb/openkca/internal/session"
	"github.com/mailsvb/openkca/internal/vault"
)

// loginBrowser signs a new browser in; form posts with its CSRF token.
func loginBrowser(t *testing.T, ts *httptest.Server) (c *http.Client, csrf string, form func(string, url.Values) *http.Response) {
	t.Helper()
	c = browser(ts)
	csrf = login(t, ts, c)
	return c, csrf, func(path string, v url.Values) *http.Response {
		t.Helper()
		v.Set("csrf", csrf)
		r, err := c.PostForm(ts.URL+path, v)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
}

func unconfirmed(t *testing.T) {
	session.ConfirmFor = 0
	t.Cleanup(func() { session.ConfirmFor = 2 * time.Minute })
}

// TestCrossOriginRefused: another website cannot use up the login attempts
// of a user's address.
func TestCrossOriginRefused(t *testing.T) {
	ts, _ := newTestServer(t)
	c := client(t, ts)
	for _, h := range []map[string]string{{"Sec-Fetch-Site": "cross-site"}, {"Origin": "https://evil.example"}} {
		for range 6 {
			r, _ := http.NewRequest("POST", ts.URL+"/login", strings.NewReader("password=x"))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			for k, v := range h {
				r.Header.Set(k, v)
			}
			res, err := c.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			if body(t, res); res.StatusCode != http.StatusForbidden {
				t.Fatalf("%v: %d", h, res.StatusCode)
			}
		}
	}
	login(t, ts, c)
	// EST and ACME clients are no browsers.
	r, _ := http.NewRequest("POST", ts.URL+"/acme/none/new-order", nil)
	r.Header.Set("Origin", "https://app.example")
	if res, err := c.Do(r); err != nil || res.StatusCode == http.StatusForbidden {
		t.Fatalf("ACME: %v %v", res, err)
	}
}

// TestConfirmLimitParallel: wrong passwords sent at the same moment count
// before they are checked.
func TestConfirmLimitParallel(t *testing.T) {
	old := vault.Default
	vault.Default = vault.Params{MemoryKiB: 8 * 1024, Time: 3, Threads: 1}
	t.Cleanup(func() { vault.Default = old })
	ts, srv := newTestServer(t)
	c, csrf, form := loginBrowser(t, ts)
	form("/", url.Values{"name": {"wa"}, "password": {"password1"}, "password2": {"password1"}})
	form("/db/wa/login", url.Values{"password": {"password1"}})
	for _, path := range []string{"/db/wa/auth", "/db/wa/methods/rekey"} {
		var mu sync.Mutex
		checked := 0
		var wg sync.WaitGroup
		for i := range 30 {
			wg.Go(func() {
				r, _ := http.NewRequest("POST", ts.URL+path, strings.NewReader(fmt.Sprintf("password=wrong-%d", i)))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				r.Header.Set("X-CSRF-Token", csrf)
				res, err := c.Do(r)
				if err != nil {
					t.Error(err)
					return
				}
				res.Body.Close()
				if res.StatusCode != http.StatusTooManyRequests && !strings.Contains(loc(res), "ratelimit") {
					mu.Lock()
					checked++
					mu.Unlock()
				}
			})
		}
		wg.Wait()
		if checked != 5 {
			t.Errorf("%s: %d wrong passwords checked", path, checked)
		}
		srv.keyLimit = auth.NewLimiter(5, time.Minute)
	}
}

// TestLockedIsNoAttempt: a database that cannot be opened does not use up
// login attempts.
func TestLockedIsNoAttempt(t *testing.T) {
	ts, srv := newTestServer(t)
	_, _, form := loginBrowser(t, ts)
	for range 7 {
		if l := loc(form("/db/none/login", url.Values{"password": {"x"}})); !strings.Contains(l, "dblogin.error.missing") {
			t.Fatalf("missing database: %s", l)
		}
	}
	if srv.dbLimit.Blocked("none") {
		t.Fatal("counted")
	}
}

// TestSlowLogin: many wrong passwords from different addresses slow the
// login down but do not shut anyone out.
func TestSlowLogin(t *testing.T) {
	old := slowLogin
	slowLogin = 300 * time.Millisecond
	t.Cleanup(func() { slowLogin = old })
	ts, srv := newTestServer(t)
	for range srv.srvAll.Max {
		srv.srvAll.Fail("")
	}
	start := time.Now()
	login(t, ts, client(t, ts))
	if d := time.Since(start); d < slowLogin {
		t.Fatalf("the login took %v", d)
	}
}

// TestPrivateKeysNeedConfirmation: an open session alone does not give away
// private keys; public parts need nothing.
func TestPrivateKeysNeedConfirmation(t *testing.T) {
	ts, srv := newTestServer(t)
	c, csrf, form := loginBrowser(t, ts)
	form("/", url.Values{"name": {"wa"}, "password": {"password1"}, "password2": {"password1"}})
	unconfirmed(t)
	form("/db/wa/login", url.Values{"password": {"password1"}})
	r := form("/db/wa/new/key", url.Values{"name": {"k"}, "type": {"EC:P-256"}})
	body(t, r)
	h, err := srv.store.Acquire(context.Background(), "wa")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release()
	snap, err := h.Snapshot(context.Background())
	if err != nil || len(snap.Keys) != 1 {
		t.Fatalf("no key: %v %s", err, loc(r))
	}
	id := fmt.Sprint(snap.Keys[0].ID)
	private, public := "", ""
	page := func() string { r, _ := c.Get(ts.URL + "/db/wa/export?id=" + id); return body(t, r) }()
	for _, o := range strings.Split(page, "<option value=\"")[1:] {
		n := o[:strings.IndexByte(o, '"')]
		tag := o[:strings.IndexByte(o, '>')]
		switch {
		case strings.Contains(tag, "data-private") && !strings.Contains(tag, "data-crypt") && private == "":
			private = n
		case !strings.Contains(tag, "data-private") && public == "":
			public = n
		}
	}
	if private == "" || public == "" {
		t.Fatalf("formats: private %q, public %q", private, public)
	}
	export := func(format string) *http.Response {
		return form("/db/wa/export", url.Values{"id": {id}, "format": {format}, "action": {"download"}})
	}
	for name, l := range map[string]string{
		"export": loc(export(private)),
		"dump":   loc(form("/db/wa/dump", url.Values{"password": {"x"}, "password2": {"x"}, "dialog": {"dump"}})),
		"ssh":    loc(form("/db/wa/item/"+id+"/ssh", url.Values{})),
	} {
		if !strings.Contains(l, "reauth=1") {
			t.Errorf("%s without a confirmation: %q", name, l)
		}
	}
	if r := export(public); r.StatusCode != http.StatusOK || strings.Contains(body(t, r), "PRIVATE") {
		t.Errorf("public key: %d", r.StatusCode)
	}
	req, _ := http.NewRequest("POST", ts.URL+"/db/wa/export", strings.NewReader(url.Values{"id": {id}, "format": {private}, "action": {"show-text"}, "csrf": {csrf}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if r, _ := c.Do(req); r.StatusCode != http.StatusForbidden {
		t.Errorf("shown as text: %d", r.StatusCode)
	}
	session.ConfirmFor = 2 * time.Minute
	form("/db/wa/auth", url.Values{"password": {"password1"}})
	if r := export(private); r.StatusCode != http.StatusOK || !strings.Contains(body(t, r), "PRIVATE KEY") {
		t.Errorf("confirmed: %d", r.StatusCode)
	}
}

// TestRemovalEndsSessions: removing a server passkey needs the server
// password and signs out who used it elsewhere; removing or changing an
// unlock method closes the database where it was opened with it. A server
// passkey can confirm.
func TestRemovalEndsSessions(t *testing.T) {
	ts, srv := newWebAuthnServer(t)
	c, csrf, form := loginBrowser(t, ts)
	mac := newSoftKey(true, false)
	addServerPasskey(t, ts.URL, c, csrf, mac, "Mac", serverPassword)
	form("/", url.Values{"name": {"wa"}, "password": {"password1"}, "password2": {"password1"}})
	form("/db/wa/login", url.Values{"password": {"password1"}})
	if st, out := serverSlot(t, ts.URL, c, csrf, "wa", mac); st != http.StatusOK {
		t.Fatalf("server passkey: %d %v", st, out)
	}
	r, _ := c.Get(ts.URL + "/db/wa/methods")
	if !strings.Contains(body(t, r), `data-webauthn="confirm"`) {
		t.Error("a server passkey is not offered to confirm")
	}

	b := browser(ts)
	if st, _ := passkeySignIn(t, ts.URL, b, mac); st != http.StatusOK || !dbOpen(t, ts.URL, b, "wa") {
		t.Fatal("sign-in with the passkey")
	}
	// Another login opened the database with that passkey.
	o, ocsrf, _ := loginBrowser(t, ts)
	_, _, raw := postJSON(t, o, ts.URL+"/db/wa/webauthn/login/begin", ocsrf, "", nil)
	postJSON(t, o, ts.URL+"/db/wa/webauthn/login/finish", ocsrf, "application/json", mac.get(t, raw))
	if !dbOpen(t, ts.URL, o, "wa") {
		t.Fatal("database login with the server passkey")
	}

	id := srv.passkeys.List()[0].ID
	if l := loc(form("/passkeys/"+id+"/delete", url.Values{})); !strings.Contains(l, "login.error.password") || srv.passkeys.Count() != 1 {
		t.Fatalf("removed without the password: %s", l)
	}
	r, _ = c.Get(ts.URL + "/passkeys?dialog=" + id + "&error=login.error.password")
	if p := body(t, r); !strings.Contains(p, `id="dlg-remove-`+id+`" aria-labelledby="dlg-remove-`+id+`-h" open`) || !strings.Contains(p, "Wrong password") {
		t.Fatal("the dialog does not show the error")
	}
	form("/passkeys/"+id+"/delete", url.Values{"password": {serverPassword}})
	if signedIn(t, ts.URL, b) {
		t.Error("still signed in with the removed passkey")
	}
	if !signedIn(t, ts.URL, o) || dbOpen(t, ts.URL, o, "wa") {
		t.Error("the database opened with the removed passkey stays open, or the login ended")
	}
	if !dbOpen(t, ts.URL, c, "wa") {
		t.Error("the browser that removed it lost its session")
	}

	// An unlock method.
	form("/db/wa/methods/password", url.Values{"label": {"Second"}, "password": {"password2"}, "password2": {"password2"}})
	d, _, dform := loginBrowser(t, ts)
	dform("/db/wa/login", url.Values{"password": {"password2"}})
	h, err := srv.store.Acquire(context.Background(), "wa")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release()
	ms, _ := h.Methods(context.Background())
	for _, m := range ms {
		if m.Label == "Second" {
			form("/db/wa/methods/"+m.UUID+"/password", url.Values{"password": {"password3"}, "password2": {"password3"}})
		}
	}
	if dbOpen(t, ts.URL, d, "wa") || !dbOpen(t, ts.URL, c, "wa") {
		t.Error("the session with the old password goes on, or the other one ended")
	}
	log, err := h.FindAudit(context.Background(), audit.Filter{Text: "password changed", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range log {
		found = found || e.Action == "database.lock" && e.Actor == "password" && e.Client != ""
	}
	if !found {
		t.Errorf("closing is not in the audit log: %+v", log)
	}
}

// TestKeepLocked: with open_databases: false a server passkey login opens
// no database and asks for no PRF output.
func TestKeepLocked(t *testing.T) {
	ts, srv := newWebAuthnServer(t)
	c, csrf, form := loginBrowser(t, ts)
	mac := newSoftKey(true, false)
	addServerPasskey(t, ts.URL, c, csrf, mac, "Mac", serverPassword)
	form("/", url.Values{"name": {"wa"}, "password": {"password1"}, "password2": {"password1"}})
	form("/db/wa/login", url.Values{"password": {"password1"}})
	serverSlot(t, ts.URL, c, csrf, "wa", mac)
	srv.cfg.WebAuthn.KeepLocked = true
	_, _, raw := postJSON(t, browser(ts), ts.URL+"/login/passkey/begin", "", "", nil)
	if prfEval(t, raw) != nil {
		t.Error("PRF output asked for")
	}
	b := browser(ts)
	if st, _ := passkeySignIn(t, ts.URL, b, mac); st != http.StatusOK || dbOpen(t, ts.URL, b, "wa") {
		t.Errorf("sign-in %d, database open %v", st, dbOpen(t, ts.URL, b, "wa"))
	}
}

func TestAnonymousCeremonies(t *testing.T) {
	var c ceremonies
	for i := range 100 {
		c.putAnonymous(fmt.Sprintf("a%d", i), &ceremony{}, time.Minute+time.Duration(i)*time.Second, "a")
	}
	if len(c.m) != maxClientCeremonies || c.take("a99") == nil || c.take("a0") != nil {
		t.Fatalf("one client holds %d", len(c.m))
	}
	c.put("signed-in", &ceremony{})
	for i := range maxAnonymousCeremonies + 100 {
		c.putAnonymous(fmt.Sprintf("b%d", i), &ceremony{}, time.Minute, fmt.Sprint(i))
	}
	if len(c.m) != maxAnonymousCeremonies+1 || c.take("signed-in") == nil {
		t.Fatalf("%d ceremonies", len(c.m))
	}
}
