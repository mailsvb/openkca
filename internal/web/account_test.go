package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/mailsvb/openkca/internal/audit"
	"github.com/mailsvb/openkca/internal/auth"
)

// tryLogin signs a fresh browser in and returns it, nil when refused.
func tryLogin(t *testing.T, ts *httptest.Server, username, password string) (*http.Client, string) {
	t.Helper()
	c := browser(ts)
	r, err := c.PostForm(ts.URL+"/login", url.Values{"username": {username}, "password": {password}})
	if err != nil {
		t.Fatal(err)
	}
	b := body(t, r)
	if r.StatusCode != http.StatusSeeOther {
		return nil, b
	}
	return c, b
}

// approveAccount has the password pw approve a change to an account, as the
// page does it, and returns the approval, "" when it is refused.
func approveAccount(t *testing.T, ts string, c *http.Client, csrf, action, pw string) (token string, status int, out map[string]any) {
	t.Helper()
	status, out, _ = postJSON(t, c, ts+"/profile/auth", csrf, "application/x-www-form-urlencoded",
		[]byte(url.Values{"approve": {action}, "password": {pw}}.Encode()))
	token, _ = out["approval"].(string)
	return token, status, out
}

// removeKey removes a passkey or security key from the account.
func removeKey(t *testing.T, ts string, c *http.Client, csrf, id, pw string) *http.Response {
	t.Helper()
	tok, _, _ := approveAccount(t, ts, c, csrf, "methods/"+id+"/remove", pw)
	r, err := c.PostForm(ts+"/profile/methods/"+id+"/remove", url.Values{"csrf": {csrf}, "approval": {tok}})
	if err != nil {
		t.Fatal(err)
	}
	body(t, r)
	return r
}

func TestLoginUsername(t *testing.T) {
	ts, _ := newTestServer(t)
	_, wrongName := tryLogin(t, ts, "root", serverPassword)
	_, wrongPassword := tryLogin(t, ts, "root", "not it")
	if !strings.Contains(wrongName, "Wrong username or password.") || wrongName != wrongPassword {
		t.Error("the answer tells what was wrong")
	}
	if !strings.Contains(wrongName, `name="username" value="root"`) {
		t.Error("the username has to be typed again")
	}
	if c, _ := tryLogin(t, ts, "", serverPassword); c != nil {
		t.Error("signed in without a username")
	}
	if c, _ := tryLogin(t, ts, " ADMIN", serverPassword); c == nil {
		t.Error("the case of the username matters")
	}
}

func TestProfileUsernameAndPassword(t *testing.T) {
	events, err := audit.OpenServer(context.Background(), t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer events.Close()
	ts, srv := newTestServer(t, func(c *Config) { c.Audit = events })
	c, csrf, form := loginBrowser(t, ts)
	other, _ := tryLogin(t, ts, "admin", serverPassword)
	post := func(path string, v url.Values, status int, want string) {
		t.Helper()
		r := form(path, v)
		b := body(t, r)
		if r.StatusCode != status || !strings.Contains(b+r.Header.Get("Location"), want) {
			t.Fatalf("%s %v: %d %s, want %d %q", path, v, r.StatusCode, r.Header.Get("Location"), status, want)
		}
	}
	approval := func(action string) string {
		t.Helper()
		tok, st, out := approveAccount(t, ts.URL, c, csrf, action, serverPassword)
		if tok == "" {
			t.Fatalf("approval of %s: %d %v", action, st, out)
		}
		return tok
	}

	post("/profile/username", url.Values{"username": {"a b"}}, 422, "without spaces")
	post("/profile/username", url.Values{"username": {"sven"}}, 303, "/users?row=administrator&reauth=1&approve=username")
	post("/profile/username", url.Values{"username": {"sven"}, "approval": {"made up"}}, 303, "reauth=1")
	if _, st, out := approveAccount(t, ts.URL, c, csrf, "username", "wrong"); st != 401 || out["error"] != "Wrong password." {
		t.Fatalf("approved with a wrong password: %d %v", st, out)
	}
	// Without JavaScript the page asks, and returns with the approval.
	r := form("/profile/auth", url.Values{"approve": {"username"}, "password": {"wrong"}, "back": {"/users?row=administrator&dialog=rename"}})
	if l := r.Header.Get("Location"); !strings.HasPrefix(l, "/users?row=administrator&dialog=rename&reauth=1&approve=username&reauth_error=") {
		t.Fatalf("refused without JavaScript: %s", l)
	}
	r = form("/profile/auth", url.Values{"approve": {"username"}, "password": {serverPassword}, "back": {"/users?row=administrator&dialog=rename"}})
	_, tok, ok := strings.Cut(r.Header.Get("Location"), "/users?row=administrator&dialog=rename&approval=")
	if !ok {
		t.Fatalf("approved without JavaScript: %s", r.Header.Get("Location"))
	}
	post("/profile/username", url.Values{"username": {"sven"}, "approval": {tok}}, 303, "/users?notice=renamed")
	if b := homePage(t, ts.URL, c); !strings.Contains(b, `<span class="user-name">sven</span>`) {
		t.Error("the menu does not show the new username")
	}
	if a, _ := tryLogin(t, ts, "admin", serverPassword); a != nil {
		t.Error("the old username still signs in")
	}

	const change = "/profile/methods/password/password"
	post(change, url.Values{"password": {"short"}, "password2": {"short"}, "dialog": {"method-password"}}, 303, "dialog=method-password&error=short")
	post(change, url.Values{"password": {"new password"}, "password2": {"other password"}}, 303, "error=mismatch")
	post(change, url.Values{"password": {"new password"}, "password2": {"new password"}}, 303, "reauth=1")
	post("/profile/methods/password", url.Values{"password": {"new password"}, "password2": {"new password"}}, 303, "error=haspassword")
	if !signedIn(t, ts.URL, other) {
		t.Fatal("the other browser was signed out too early")
	}
	post(change, url.Values{"password": {"new password"}, "password2": {"new password"}, "approval": {approval("methods/password/password")}}, 303, "notice=password")
	if signedIn(t, ts.URL, other) || !signedIn(t, ts.URL, c) {
		t.Error("a new password must sign out the other browsers only")
	}
	srv.srvLimit.Reset(auth.ClientKey("127.0.0.1"))
	if a, _ := tryLogin(t, ts, "sven", serverPassword); a != nil {
		t.Error("the old password still signs in")
	}
	if a, _ := tryLogin(t, ts, "sven", "new password"); a == nil {
		t.Error("the new password does not sign in")
	}

	list, err := events.List(context.Background(), audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, e := range list {
		found[e.Action+"|"+e.Actor+"|"+e.Detail] = true
	}
	for _, want := range []string{"server.login|admin (password)|password", "server.username_change|admin (password)|admin → sven",
		"server.password_change|sven (password)|", "server.login_failed|unknown|password: unknown username",
		"server.login_failed|unknown|password: wrong password for sven"} {
		if !found[want] {
			t.Errorf("the audit log lacks %s in %v", want, found)
		}
	}
}

// The pages of their own until 0.25 lead to the profile.
func TestProfileRedirects(t *testing.T) {
	ts, _ := newTestServer(t)
	c, _, _ := loginBrowser(t, ts)
	for name, section := range map[string]string{"passkeys": "methods", "sessions": "sessions"} {
		r, _ := c.Get(ts.URL + "/" + name)
		if l := r.Header.Get("Location"); r.StatusCode != http.StatusSeeOther || l != "/profile#"+section {
			t.Errorf("%s: %d %s", name, r.StatusCode, l)
		}
	}
}

// A passkey approves one change, once, and only the one it was used for.
func TestProfileConfirmWithPasskey(t *testing.T) {
	ts, srv := newWebAuthnServer(t)
	c, csrf, form := loginBrowser(t, ts)
	begin := func(c *http.Client, csrf, action string) (int, []byte) {
		t.Helper()
		st, _, raw := postJSON(t, c, ts.URL+"/profile/webauthn/confirm/begin", csrf, "application/x-www-form-urlencoded",
			[]byte(url.Values{"approve": {action}}.Encode()))
		return st, raw
	}
	if st, _ := begin(c, csrf, "username"); st != http.StatusNotFound {
		t.Fatalf("confirmation without a passkey: %d", st)
	}
	mac := newSoftKey(true, false)
	if st, out := addServerPasskey(t, ts.URL, c, csrf, mac, "Mac", serverPassword); st != http.StatusOK {
		t.Fatalf("register: %d %v", st, out)
	}
	if r, _ := c.Get(ts.URL + "/profile"); !strings.Contains(body(t, r), "data-reauth-key") {
		t.Error("the profile offers no confirmation with a passkey")
	}
	approve := func(action string) string {
		t.Helper()
		st, raw := begin(c, csrf, action)
		if st != http.StatusOK {
			t.Fatalf("begin %s: %d", action, st)
		}
		if !strings.Contains(string(raw), `"userVerification":"required"`) {
			t.Errorf("no user verification asked for: %s", raw)
		}
		st, out, _ := postJSON(t, c, ts.URL+"/profile/webauthn/confirm/finish", csrf, "application/json", mac.get(t, raw))
		if st != http.StatusOK {
			t.Fatalf("finish %s: %d %v", action, st, out)
		}
		return out["approval"].(string)
	}
	const setPassword = "methods/password/password"
	changed := func(form func(string, url.Values) *http.Response, pw, approval string) bool {
		t.Helper()
		r := form("/profile/methods/password/password", url.Values{"password": {pw}, "password2": {pw}, "approval": {approval}})
		body(t, r)
		return strings.Contains(loc(r), "notice=password")
	}

	if st, _ := begin(c, csrf, "something else"); st != http.StatusNotFound {
		t.Errorf("unknown change: %d", st)
	}
	if changed(form, "password-a", approve("username")) {
		t.Error("an approval for the username set a password")
	}
	_, _, otherForm := loginBrowser(t, ts)
	tok := approve(setPassword)
	if changed(otherForm, "password-b", tok) {
		t.Error("another session used the approval")
	}
	if !changed(form, "password-c", tok) {
		t.Error("approved change refused")
	}
	if changed(form, "password-d", tok) {
		t.Error("an approval counted twice")
	}
	if a, _ := tryLogin(t, ts, "admin", "password-c"); a == nil {
		t.Error("the new password does not sign in")
	}

	// A passkey that is not the registered one confirms nothing.
	forged := newSoftKey(true, false)
	forged.id, forged.userHandle = mac.id, mac.userHandle
	_, raw := begin(c, csrf, setPassword)
	if st, out, _ := postJSON(t, c, ts.URL+"/profile/webauthn/confirm/finish", csrf, "application/json", forged.get(t, raw)); st != http.StatusUnauthorized || out["approval"] != nil {
		t.Errorf("forged: %d %v", st, out)
	}

	// Add and remove a passkey with a passkey.
	phone := newSoftKey(true, false)
	st, out, raw := postJSON(t, c, ts.URL+"/profile/webauthn/register/begin", csrf, "application/x-www-form-urlencoded",
		[]byte(url.Values{"type": {"passkey"}, "label": {"Phone"}, "approval": {approve("methods/key")}}.Encode()))
	if st != http.StatusOK {
		t.Fatalf("add: %d %v", st, out)
	}
	if !strings.Contains(string(raw), `"name":"admin"`) {
		t.Errorf("the new passkey is not named after the user: %s", raw)
	}
	if st, out, _ = postJSON(t, c, ts.URL+"/profile/webauthn/register/finish", csrf, "application/json", phone.create(t, raw)); st != http.StatusOK {
		t.Fatalf("add: %d %v", st, out)
	}
	k, _ := srv.passkeys.ByCredential(phone.id)
	m, _ := srv.passkeys.ByCredential(mac.id)
	remove := func(id string) string { return "methods/" + id + "/remove" }
	if r := form("/profile/"+remove(m.ID), url.Values{"approval": {approve(remove(k.ID))}}); strings.Contains(loc(r), "notice=") {
		t.Errorf("removed another passkey: %s", loc(r))
	}
	if r := form("/profile/"+remove(k.ID), url.Values{"approval": {approve(remove(k.ID))}}); !strings.Contains(loc(r), "notice=removed") {
		t.Errorf("remove: %s", loc(r))
	}
	if n, _ := srv.passkeys.Total(); n != 1 {
		t.Errorf("%d passkeys left", n)
	}
}
