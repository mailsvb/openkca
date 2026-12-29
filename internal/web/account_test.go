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
	c, _, form := loginBrowser(t, ts)
	other, _ := tryLogin(t, ts, "admin", serverPassword)
	post := func(path string, v url.Values, status int, want string) {
		t.Helper()
		r := form(path, v)
		b := body(t, r)
		if r.StatusCode != status || !strings.Contains(b+r.Header.Get("Location"), want) {
			t.Fatalf("%s %v: %d %s, want %d %q", path, v, r.StatusCode, r.Header.Get("Location"), status, want)
		}
	}

	post("/profile/username", url.Values{"username": {"a b"}, "password": {serverPassword}}, 422, "without spaces")
	post("/profile/username", url.Values{"username": {"sven"}, "password": {"wrong"}}, 401, "Wrong password.")
	post("/profile/username", url.Values{"username": {"sven"}}, 401, "Wrong password.")
	post("/profile/username", url.Values{"username": {"sven"}, "approval": {"made up"}}, 403, "Confirm again")
	post("/profile/username", url.Values{"username": {"sven"}, "password": {serverPassword}}, 303, "notice=username")
	if b := homePage(t, ts.URL, c); !strings.Contains(b, `<span class="user-name">sven</span>`) {
		t.Error("the menu does not show the new username")
	}
	if a, _ := tryLogin(t, ts, "admin", serverPassword); a != nil {
		t.Error("the old username still signs in")
	}

	post("/profile/password", url.Values{"new_password": {"short"}, "new_password2": {"short"}, "password": {serverPassword}}, 422, "at least 8")
	post("/profile/password", url.Values{"new_password": {"new password"}, "new_password2": {"other password"}, "password": {serverPassword}}, 422, "do not match")
	post("/profile/password", url.Values{"new_password": {"new password"}, "new_password2": {"new password"}, "password": {"wrong"}}, 401, "Wrong password.")
	if !signedIn(t, ts.URL, other) {
		t.Fatal("the other browser was signed out too early")
	}
	post("/profile/password", url.Values{"new_password": {"new password"}, "new_password2": {"new password"}, "password": {serverPassword}}, 303, "notice=password")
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
	for _, name := range []string{"passkeys", "sessions"} {
		r, _ := c.Get(ts.URL + "/" + name)
		if l := r.Header.Get("Location"); r.StatusCode != http.StatusSeeOther || l != "/profile#"+name {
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
		st, _, raw := postJSON(t, c, ts.URL+"/profile/confirm/begin", csrf, "application/x-www-form-urlencoded",
			[]byte(url.Values{"action": {action}}.Encode()))
		return st, raw
	}
	if st, _ := begin(c, csrf, "username"); st != http.StatusNotFound {
		t.Fatalf("confirmation without a passkey: %d", st)
	}
	mac := newSoftKey(true, false)
	if st, out := addServerPasskey(t, ts.URL, c, csrf, mac, "Mac", serverPassword); st != http.StatusOK {
		t.Fatalf("register: %d %v", st, out)
	}
	if r, _ := c.Get(ts.URL + "/profile"); !strings.Contains(body(t, r), "data-confirm-passkey") {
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
		st, out, _ := postJSON(t, c, ts.URL+"/profile/confirm/finish", csrf, "application/json", mac.get(t, raw))
		if st != http.StatusOK {
			t.Fatalf("finish %s: %d %v", action, st, out)
		}
		return out["approval"].(string)
	}
	newPassword := func(form func(string, url.Values) *http.Response, pw, approval string) int {
		t.Helper()
		r := form("/profile/password", url.Values{"new_password": {pw}, "new_password2": {pw}, "approval": {approval}})
		body(t, r)
		return r.StatusCode
	}

	if st, _ := begin(c, csrf, "something else"); st != http.StatusNotFound {
		t.Errorf("unknown change: %d", st)
	}
	if st := newPassword(form, "password-a", approve("username")); st != http.StatusForbidden {
		t.Errorf("an approval for the username set a password: %d", st)
	}
	_, _, otherForm := loginBrowser(t, ts)
	tok := approve("password")
	if st := newPassword(otherForm, "password-b", tok); st != http.StatusForbidden {
		t.Errorf("another session used the approval: %d", st)
	}
	if st := newPassword(form, "password-c", tok); st != http.StatusSeeOther {
		t.Errorf("approved change: %d", st)
	}
	if st := newPassword(form, "password-d", tok); st != http.StatusForbidden {
		t.Errorf("an approval counted twice: %d", st)
	}
	if a, _ := tryLogin(t, ts, "admin", "password-c"); a == nil {
		t.Error("the new password does not sign in")
	}

	// A passkey that is not the registered one confirms nothing.
	forged := newSoftKey(true, false)
	forged.id, forged.userHandle = mac.id, mac.userHandle
	_, raw := begin(c, csrf, "password")
	if st, out, _ := postJSON(t, c, ts.URL+"/profile/confirm/finish", csrf, "application/json", forged.get(t, raw)); st != http.StatusUnauthorized || out["approval"] != nil {
		t.Errorf("forged: %d %v", st, out)
	}

	// Add and remove a passkey with a passkey.
	phone := newSoftKey(true, false)
	st, out, raw := postJSON(t, c, ts.URL+"/passkeys/register/begin", csrf, "application/x-www-form-urlencoded",
		[]byte(url.Values{"label": {"Phone"}, "approval": {approve("passkey-add")}}.Encode()))
	if st != http.StatusOK {
		t.Fatalf("add: %d %v", st, out)
	}
	if !strings.Contains(string(raw), `"name":"admin"`) {
		t.Errorf("the new passkey is not named after the user: %s", raw)
	}
	if st, out, _ = postJSON(t, c, ts.URL+"/passkeys/register/finish", csrf, "application/json", phone.create(t, raw)); st != http.StatusOK {
		t.Fatalf("add: %d %v", st, out)
	}
	k, _ := srv.passkeys.ByCredential(phone.id)
	m, _ := srv.passkeys.ByCredential(mac.id)
	tok = approve("passkey-remove:" + k.ID)
	if r := form("/passkeys/"+m.ID+"/delete", url.Values{"approval": {tok}}); r.StatusCode != http.StatusForbidden {
		t.Errorf("removed another passkey: %d", r.StatusCode)
	}
	if r := form("/passkeys/"+k.ID+"/delete", url.Values{"approval": {approve("passkey-remove:" + k.ID)}}); r.StatusCode != http.StatusSeeOther {
		t.Errorf("remove: %d", r.StatusCode)
	}
	if n := srv.passkeys.Total(); n != 1 {
		t.Errorf("%d passkeys left", n)
	}
}
