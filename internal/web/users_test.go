package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/mailsvb/openkca/internal/audit"
	"github.com/mailsvb/openkca/internal/auth"
	"github.com/mailsvb/openkca/internal/session"
)

const managerPassword = "managerpass1"

var linkRE = regexp.MustCompile(`value="(https?://[^"]*/welcome)#([^"]+)"`)

// as is a signed-in browser.
type as struct {
	t    *testing.T
	ts   *httptest.Server
	c    *http.Client
	csrf string
}

// userAction is the change to a user a form sent to path makes, "" for none
// that needs an approval.
func userAction(path string) string {
	if path == "/users" {
		return actUserCreate
	}
	rest, ok := strings.CutPrefix(path, "/users/")
	id, what, _ := strings.Cut(rest, "/")
	kind := map[string]string{"rename": actUserRename, "reset": actUserReset, "passkeys/remove": actUserPasskeys, "activate": actUserActivate, "delete": actUserDelete}[what]
	if !ok || kind == "" {
		return ""
	}
	return kind + id
}

// post sends a form. In user management, the field password is the
// administrator's, who approves the change with it first.
func (a as) post(path string, v url.Values) (*http.Response, string) {
	a.t.Helper()
	if v == nil {
		v = url.Values{}
	}
	if action := userAction(path); action != "" && v.Has("password") {
		tok, st, out := approveAccount(a.t, a.ts.URL, a.c, a.csrf, action, v.Get("password"))
		if tok == "" && st != http.StatusNotFound {
			msg, _ := out["error"].(string)
			return &http.Response{StatusCode: st, Header: http.Header{}}, msg
		}
		v.Del("password")
		v.Set("approval", tok)
	}
	v.Set("csrf", a.csrf)
	r, err := a.c.PostForm(a.ts.URL+path, v)
	if err != nil {
		a.t.Fatal(err)
	}
	return r, body(a.t, r)
}

func (a as) get(path string) (*http.Response, string) {
	a.t.Helper()
	r, err := a.c.Get(a.ts.URL + path)
	if err != nil {
		a.t.Fatal(err)
	}
	return r, body(a.t, r)
}

func (a as) csrfNow() string {
	_, p := a.get("/")
	if m := csrfRE.FindStringSubmatch(p); m != nil {
		return m[1]
	}
	return ""
}

func adminBrowser(t *testing.T, ts *httptest.Server) as {
	c := browser(ts)
	return as{t, ts, c, login(t, ts, c)}
}

func signInAs(t *testing.T, ts *httptest.Server, name, pw string) as {
	t.Helper()
	c, page := tryLogin(t, ts, name, pw)
	if c == nil {
		t.Fatalf("%s cannot sign in: %s", name, page)
	}
	a := as{t: t, ts: ts, c: c}
	a.csrf = a.csrfNow()
	return a
}

// newManager creates a user and sets their password with the one-time link.
func newManager(t *testing.T, srv *Server, admin as, name string) (auth.User, as) {
	t.Helper()
	r, page := admin.post("/users", url.Values{"username": {name}, "password": {serverPassword}})
	m := linkRE.FindStringSubmatch(page)
	if r.StatusCode != http.StatusOK || m == nil {
		t.Fatalf("create %s: %d, link %v", name, r.StatusCode, m)
	}
	a := redeem(t, admin.ts, m[2], managerPassword)
	for _, u := range srv.users.List() {
		if u.Username == name {
			return u, a
		}
	}
	t.Fatal("no such user")
	return auth.User{}, a
}

func redeem(t *testing.T, ts *httptest.Server, token, pw string) as {
	t.Helper()
	c := browser(ts)
	r, err := c.PostForm(ts.URL+"/welcome", url.Values{"token": {token}})
	if err != nil {
		t.Fatal(err)
	}
	if body(t, r); loc(r) != "/profile/restore" {
		t.Fatalf("one-time link: %d %s", r.StatusCode, loc(r))
	}
	r, _ = c.Get(ts.URL + "/profile/restore")
	m := csrfRE.FindStringSubmatch(body(t, r))
	if m == nil {
		t.Fatal("no page to set up the sign-in")
	}
	r, _ = c.PostForm(ts.URL+"/profile/restore", url.Values{"csrf": {m[1]}, "password": {pw}, "password2": {pw}})
	if body(t, r); r.StatusCode != http.StatusSeeOther || loc(r) != "/" {
		t.Fatalf("setting a password: %d %s", r.StatusCode, loc(r))
	}
	a := as{t: t, ts: ts, c: c}
	a.csrf = a.csrfNow()
	return a
}

// TestManagerRoutes: a manager gets to none of the administrator's pages
// and actions, whether or not a link leads there. Every route registered
// for the administrator is tried, so a new one is covered by itself; those
// that must be among them are named.
func TestManagerRoutes(t *testing.T) {
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	routes := map[string]bool{}
	for _, m := range regexp.MustCompile(`m\.HandleFunc\("((?:GET|POST) [^"]+)", admin\(`).FindAllStringSubmatch(string(src), -1) {
		routes[m[1]] = true
	}
	for _, r := range []string{"GET /users", "POST /users", "GET /users/{id}", "GET /users/{id}/menu", "POST /users/{id}/rename", "POST /users/{id}/reset",
		"POST /users/{id}/passkeys/remove", "POST /users/{id}/sessions/end", "POST /users/{id}/deactivate", "POST /users/{id}/activate",
		"POST /users/{id}/delete", "GET /events", "POST /events/verify", "POST /events/export", "GET /new", "GET /new/{mode}",
		"POST /{$}", "POST /import", "POST /db/{name}/methods/background", "POST /db/{name}/methods/background/stop", "POST /profile/username"} {
		if !routes[r] {
			t.Errorf("%s is not for the administrator only", r)
		}
	}
	ts, srv := newTestServer(t)
	admin := adminBrowser(t, ts)
	admin.post("/", url.Values{"name": {"lab"}, "password": {"password-lab"}, "password2": {"password-lab"}})
	u, anna := newManager(t, srv, admin, "anna")
	if r, _ := anna.post("/db/lab/login", url.Values{"password": {"password-lab"}}); loc(r) != "/db/lab/" {
		t.Fatalf("a manager who knows the password cannot open the database: %s", loc(r))
	}
	for route := range routes {
		method, path, _ := strings.Cut(route, " ")
		path = strings.NewReplacer("{$}", "", "{id}", u.ID, "{mode}", "create", "{name}", "lab").Replace(path)
		var r *http.Response
		var page string
		if method == "GET" {
			r, page = anna.get(path)
		} else {
			r, page = anna.post(path, url.Values{"username": {"x"}, "name": {"x"}, "password": {managerPassword}, "password2": {managerPassword}})
		}
		if r.StatusCode != http.StatusForbidden || !strings.Contains(page, "Only the administrator") {
			t.Errorf("%s: %d", route, r.StatusCode)
		}
	}
	// Nor with a confirmation for one of these changes.
	for _, action := range []string{"user-create", "user-delete:" + u.ID, "username"} {
		if srv.describeChange(asRequest(srv, u), action) != "" {
			t.Errorf("a manager can confirm %s", action)
		}
	}
	if _, page := anna.get("/"); strings.Contains(page, `href="/users"`) || strings.Contains(page, `href="/events"`) || strings.Contains(page, `href="/new"`) ||
		!strings.Contains(page, "Manager") {
		t.Error("the menus offer a manager what they may not do")
	}
	if _, page := admin.get("/"); !strings.Contains(page, `href="/users"`) || !strings.Contains(page, `href="/events"`) || !strings.Contains(page, `href="/new"`) {
		t.Error("the administrator's menus lack something")
	}
	if len(srv.users.List()) != 2 {
		t.Errorf("users: %+v", srv.users.List())
	}
}

// asRequest is a request of a session of u.
func asRequest(srv *Server, u auth.User) *http.Request {
	ss, _ := srv.auth.Create(auth.Login{User: u.ID})
	r := httptest.NewRequest("POST", "/", nil)
	return r.WithContext(context.WithValue(r.Context(), ctxServer, ss))
}

// srvUser returns whose server session id is, "" when there is none.
func srvUser(srv *Server, id string) string {
	for _, i := range srv.auth.List() {
		if i.ID == id {
			return i.User
		}
	}
	return ""
}

// TestAdministratorStays: nothing in user management touches the
// administrator's account.
func TestAdministratorStays(t *testing.T) {
	ts, srv := newTestServer(t)
	admin := adminBrowser(t, ts)
	before := srv.users.Admin()
	before.LastLogin = before.LastLogin.UTC()
	for _, what := range []string{"rename", "reset", "passkeys/remove", "sessions/end", "deactivate", "activate", "delete"} {
		if r, _ := admin.post("/users/administrator/"+what, url.Values{"username": {"x"}, "password": {serverPassword}}); r.StatusCode != http.StatusForbidden {
			t.Errorf("%s: %d", what, r.StatusCode)
		}
	}
	if after := srv.users.Admin(); !reflect.DeepEqual(after, before) || !signedIn(t, ts.URL, admin.c) {
		t.Errorf("the administrator changed: %+v", after)
	}
	if r, _ := admin.get("/users/administrator"); loc(r) != "/profile" {
		t.Errorf("page: %s", loc(r))
	}
	// Whatever a form says, a new user is a manager.
	admin.post("/users", url.Values{"username": {"eve"}, "role": {"administrator"}, "password": {serverPassword}})
	for _, u := range srv.users.List() {
		if u.Admin() != (u.Username == "admin") {
			t.Errorf("%s is %s", u.Username, u.Role)
		}
	}
}

func TestUserLife(t *testing.T) {
	events, err := audit.OpenServer(context.Background(), t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer events.Close()
	ts, srv := newTestServer(t, func(c *Config) { c.Audit = events })
	admin := adminBrowser(t, ts)
	admin.post("/", url.Values{"name": {"lab"}, "password": {"password-lab"}, "password2": {"password-lab"}})

	// Every change needs a confirmation, and names are unique.
	for want, v := range map[string]url.Values{
		"Wrong password.":                        {"username": {"anna"}, "password": {"wrong"}},
		"without spaces":                         {"username": {"a b"}, "password": {serverPassword}},
		"There is a user with this name already": {"username": {"ADMIN"}, "password": {serverPassword}},
	} {
		if r, page := admin.post("/users", v); r.StatusCode < 400 || !strings.Contains(page, want) {
			t.Errorf("%q: %d", want, r.StatusCode)
		}
	}

	// A new user cannot sign in before using the link, whose page tells
	// their name and uses nothing up.
	_, page := admin.post("/users", url.Values{"username": {"anna"}, "password": {serverPassword}})
	m := linkRE.FindStringSubmatch(page)
	if m == nil || m[1] != ts.URL+"/welcome" {
		t.Fatalf("link %v", m)
	}
	u := srv.users.List()[1]
	if _, page := admin.get("/users/" + u.ID); strings.Contains(page, m[2]) {
		t.Error("the link is shown twice")
	}
	if c, _ := tryLogin(t, ts, "anna", ""); c != nil {
		t.Fatal("signed in without a password")
	}
	guest := as{t: t, ts: ts, c: browser(ts)}
	if _, page := guest.get("/welcome"); !strings.Contains(page, "data-welcome") {
		t.Error("no form for the link")
	}
	for range 2 {
		if r, _ := guest.post("/welcome", url.Values{"token": {m[2]}}); loc(r) != "/profile/restore" {
			t.Fatalf("link: %d %s", r.StatusCode, loc(r))
		}
		_, page := guest.get("/profile/restore")
		if !strings.Contains(page, "Welcome, anna") || strings.Contains(page, "data-restore-removed") {
			t.Fatal("the page for a new user")
		}
		guest.csrf = csrfRE.FindStringSubmatch(page)[1]
	}
	// The administrator is asked before the link ends their session.
	if r, page := admin.post("/welcome", url.Values{"token": {m[2]}}); r.StatusCode != 200 || !strings.Contains(page, "In this browser admin is signed in") {
		t.Errorf("the link in the administrator's browser: %d", r.StatusCode)
	}
	if r, _ := guest.post("/profile/restore", url.Values{"password": {"short"}, "password2": {"short"}}); loc(r) != "/profile/restore?error=short" {
		t.Errorf("short password: %s", loc(r))
	}
	if r, _ := guest.post("/profile/restore", url.Values{"password": {"password-1"}, "password2": {"password-2"}}); loc(r) != "/profile/restore?error=mismatch" {
		t.Errorf("different passwords: %s", loc(r))
	}
	anna := redeem(t, ts, m[2], managerPassword)
	if r, _ := guest.post("/welcome", url.Values{"token": {m[2]}}); r.StatusCode != 403 {
		t.Errorf("the link worked twice: %d", r.StatusCode)
	}
	if signedIn(t, ts.URL, guest.c) {
		t.Error("the other browser with the link is still signed in")
	}

	open := func(a as) {
		t.Helper()
		if r, _ := a.post("/db/lab/login", url.Values{"password": {"password-lab"}}); loc(r) != "/db/lab/" {
			t.Fatalf("open: %s", loc(r))
		}
	}
	gone := func(a as, why string) {
		t.Helper()
		if signedIn(t, ts.URL, a.c) {
			t.Errorf("%s: still signed in", why)
		}
		srv.dbs.EndWhere("test", func(ds *session.Session) bool {
			if ds.ServerID != "" && srvUser(srv, ds.ServerID) == "" {
				t.Errorf("%s: a database is still open", why)
			}
			return false
		})
	}
	open(anna)

	// Rename: signed in as before, under the new name.
	if r, _ := admin.post("/users/"+u.ID+"/rename", url.Values{"username": {"Admin"}, "password": {serverPassword}}); r.StatusCode != 409 {
		t.Errorf("renamed to a name that is taken: %d", r.StatusCode)
	}
	if r, _ := admin.post("/users/"+u.ID+"/rename", url.Values{"username": {"anna.b"}, "password": {serverPassword}}); r.StatusCode != 303 {
		t.Fatalf("rename: %d", r.StatusCode)
	}
	if _, page := anna.get("/"); !strings.Contains(page, `<span class="user-name">anna.b</span>`) {
		t.Error("the new name is not shown")
	}

	// End the sessions: at once, without a confirmation.
	admin.post("/users/"+u.ID+"/sessions/end", nil)
	gone(anna, "sessions ended")

	// Deactivate and activate.
	anna = signInAs(t, ts, "anna.b", managerPassword)
	open(anna)
	admin.post("/users/"+u.ID+"/deactivate", nil)
	gone(anna, "deactivated")
	if c, page := tryLogin(t, ts, "anna.b", managerPassword); c != nil || !strings.Contains(page, "deactivated") {
		t.Error("a deactivated user signed in, or was not told")
	}
	if _, page := tryLogin(t, ts, "anna.b", "wrong"); strings.Contains(page, "deactivated") {
		t.Error("told somebody without the password that the user is deactivated")
	}
	if r, _ := admin.post("/users/"+u.ID+"/activate", nil); !strings.Contains(loc(r), "reauth=1") {
		t.Errorf("activated without a confirmation: %d", r.StatusCode)
	}
	admin.post("/users/"+u.ID+"/activate", url.Values{"password": {serverPassword}})
	srv.srvLimit.Reset(auth.ClientKey("127.0.0.1"))

	// Reset: the old password and the sessions are gone at once.
	anna = signInAs(t, ts, "anna.b", managerPassword)
	open(anna)
	_, page = admin.post("/users/"+u.ID+"/reset", url.Values{"password": {serverPassword}})
	if m = linkRE.FindStringSubmatch(page); m == nil {
		t.Fatal("no link after the reset")
	}
	gone(anna, "reset")
	if c, _ := tryLogin(t, ts, "anna.b", managerPassword); c != nil {
		t.Error("the old password works after the reset")
	}
	anna = redeem(t, ts, m[2], "another pass 1")
	open(anna)

	// Delete.
	if r, _ := admin.post("/users/"+u.ID+"/delete", url.Values{"password": {"wrong"}}); r.StatusCode != 401 {
		t.Errorf("deleted without the password: %d", r.StatusCode)
	}
	if r, _ := admin.post("/users/"+u.ID+"/delete", url.Values{"password": {serverPassword}}); loc(r) != "/users?notice=deleted" {
		t.Fatalf("delete: %d %s", r.StatusCode, loc(r))
	}
	gone(anna, "deleted")
	if r, _ := admin.get("/users/" + u.ID); r.StatusCode != 404 {
		t.Errorf("deleted user's page: %d", r.StatusCode)
	}

	list, _ := events.List(context.Background(), audit.Filter{})
	found := map[string]bool{}
	for _, e := range list {
		found[e.Action+"|"+e.Actor+"|"+e.Detail] = true
		if strings.Contains(e.Detail, m[2]) {
			t.Error("a link is in the audit log")
		}
	}
	for _, want := range []string{"server.user_create|admin (password)|anna", "server.user_setup|anna (one-time link)|anna: password",
		"server.user_rename|admin (password)|anna → anna.b", "server.user_sessions_end|admin (password)|anna.b: all",
		"server.user_deactivate|admin (password)|anna.b", "server.user_activate|admin (password)|anna.b", "server.user_reset|admin (password)|anna.b",
		"server.user_delete|admin (password)|anna.b", "server.login_failed|unknown|password: anna.b is deactivated"} {
		if !found[want] {
			t.Errorf("the audit log lacks %s", want)
		}
	}
}

// TestAccountPages: a user's page and one's own profile begin the same way,
// and what changes an account is in the row menu of the table of users only.
func TestAccountPages(t *testing.T) {
	ts, srv := newTestServer(t)
	admin := adminBrowser(t, ts)
	u, anna := newManager(t, srv, admin, "anna")
	const back = `<a class="back-button" href="/users"`
	for _, c := range []struct {
		who         as
		path, name  string
		role        string
		back, other bool
	}{
		{admin, "/profile", "admin", "Administrator", true, false},
		{admin, "/users/" + u.ID, "anna", "Manager", true, true},
		{anna, "/profile", "anna", "Manager", false, false}, // managers cannot see the users
	} {
		_, page := c.who.get(c.path)
		section := between(page, `<section class="card" id="account"`, "</section>")
		if !strings.Contains(page, ">"+c.name+"</h1>") || !strings.Contains(section, ">Account</h2>") ||
			!strings.Contains(section, "<dd>"+c.name+"</dd>") || !strings.Contains(section, "<dd>"+c.role+"</dd>") {
			t.Errorf("%s of %s: %s", c.path, c.name, section)
		}
		if strings.Contains(page, back) != c.back {
			t.Errorf("%s of %s: link to the users", c.path, c.name)
		}
		if strings.Contains(section, "last sign-in") != c.other || strings.Contains(section, "Can sign in") != c.other {
			t.Errorf("%s of %s: what only the administrator sees of others: %s", c.path, c.name, section)
		}
		for _, not := range []string{"/rename\"", "/reset\"", "/deactivate\"", "/delete\"", "/profile/username"} {
			if strings.Contains(page, not) {
				t.Errorf("%s of %s has %s", c.path, c.name, not)
			}
		}
	}

	menu := func(id string, want ...string) {
		t.Helper()
		_, list := admin.get("/users")
		_, m := admin.get("/users/" + id + "/menu")
		row := between(list, `data-src="/users/`+id+`/menu"`, "</td>")
		if got := menuEntries(between(m, "<div data-rowmenu-items>", "<div data-rowmenu-dialogs>")); !slices.Equal(got, want) || !slices.Equal(menuEntries(row), want) {
			t.Errorf("menu of %s: %q, in the table %q", id, got, menuEntries(row))
		}
		for _, d := range regexp.MustCompile(`data-open-dialog="([^"]+)"`).FindAllStringSubmatch(m, -1) {
			if strings.Count(m, ` id="`+d[1]+`"`) != 1 {
				t.Errorf("no dialog %s", d[1])
			}
		}
	}
	q := func(id, dialog string) string { return "/users?row=" + id + "&amp;dialog=" + dialog }
	menu(auth.AdministratorID, q(auth.AdministratorID, "rename")+" Change username")
	menu(u.ID, q(u.ID, "rename")+" Change username", q(u.ID, "reset")+" Reset sign-in", "/users/"+u.ID+"/deactivate Deactivate", q(u.ID, "delete")+" Delete user")
	if r, _ := admin.post("/users/"+u.ID+"/deactivate", nil); loc(r) != "/users?notice=deactivated" {
		t.Errorf("deactivated: %s", loc(r))
	}
	menu(u.ID, q(u.ID, "rename")+" Change username", q(u.ID, "activate")+" Activate", q(u.ID, "delete")+" Delete user")
	if r, _ := admin.get("/users/nobody/menu"); r.StatusCode != http.StatusNotFound {
		t.Errorf("menu of nobody: %d", r.StatusCode)
	}

	// Without JavaScript the entry's address shows the dialog, and asks for
	// the approval on the way.
	open := func(page, id string) bool {
		return regexp.MustCompile(`<dialog [^>]*id="` + regexp.QuoteMeta(id) + `"[^>]* open data-autoopen`).MatchString(page)
	}
	if _, page := admin.get("/users?row=" + u.ID + "&dialog=delete"); !open(page, "dlg-delete-"+u.ID) || open(page, "dlg-rename-"+u.ID) {
		t.Error("the dialog of the address is not open")
	}
	r, _ := admin.post("/users/"+u.ID+"/delete", url.Values{"dialog": {"delete"}})
	if l := loc(r); !strings.HasPrefix(l, "/users?row="+u.ID+"&dialog=delete&reauth=1") {
		t.Errorf("without an approval: %s", l)
	} else if _, page := admin.get(l); !strings.Contains(page, `name="back" value="/users?dialog=delete&amp;row=`+u.ID+`"`) {
		t.Error("the approval does not lead back to the dialog")
	}
	// A refused name stays in the form, in the dialog of its row.
	for id, path := range map[string]string{u.ID: "/users/" + u.ID + "/rename", auth.AdministratorID: "/profile/username"} {
		if r, page := admin.post(path, url.Values{"username": {"a b"}}); r.StatusCode != 422 || !open(page, "dlg-rename-"+id) || !strings.Contains(page, `value="a b"`) {
			t.Errorf("%s: %d", path, r.StatusCode)
		}
	}
}

// TestUsersApart: users neither see nor change what is another's.
func TestUsersApart(t *testing.T) {
	ts, srv := newWebAuthnServer(t)
	approveAll(ts)
	admin := adminBrowser(t, ts)
	admin.post("/", url.Values{"name": {"lab"}, "password": {"password-lab"}, "password2": {"password-lab"}})
	admin.post("/", url.Values{"name": {"other"}, "password": {"password-oth"}, "password2": {"password-oth"}})
	ua, anna := newManager(t, srv, admin, "anna")
	_, bert := newManager(t, srv, admin, "bert")

	// Passkeys: the same name for two users, each signs its own user in.
	mac, phone := newSoftKey(true, false), newSoftKey(true, false)
	if st, out := addServerPasskey(t, ts.URL, admin.c, admin.csrf, mac, "Mac", serverPassword); st != 200 {
		t.Fatalf("admin's passkey: %v", out)
	}
	if st, out := addServerPasskey(t, ts.URL, anna.c, anna.csrf, phone, "Mac", managerPassword); st != 200 {
		t.Fatalf("anna's passkey: %v", out)
	}
	if string(mac.userHandle) == string(phone.userHandle) {
		t.Error("two users share a user handle")
	}
	for name, k := range map[string]*softKey{"admin": mac, "anna": phone} {
		c := browser(ts)
		if st, out := passkeySignIn(t, ts.URL, c, k); st != 200 {
			t.Fatalf("%s: %v", name, out)
		}
		if page := homePage(t, ts.URL, c); !strings.Contains(page, `<span class="user-name">`+name+`</span>`) {
			t.Errorf("%s's passkey signed somebody else in", name)
		}
	}
	// A passkey that claims to be another user's is refused.
	swapped := *phone
	swapped.userHandle = mac.userHandle
	if st, _ := passkeySignIn(t, ts.URL, browser(ts), &swapped); st != http.StatusUnauthorized {
		t.Errorf("wrong user handle: %d", st)
	}
	ka, _ := srv.passkeys.ByCredential(mac.id)
	r := removeKey(t, ts.URL, anna.c, anna.csrf, ka.ID, managerPassword)
	if n, _ := srv.passkeys.Total(); r.StatusCode != 404 || n != 2 {
		t.Errorf("anna removed the administrator's passkey: %d", r.StatusCode)
	}

	// Sessions: only one's own are listed and can be ended.
	adminID := ""
	for _, i := range srv.auth.List() {
		if i.User == auth.AdministratorID {
			adminID = i.ID
		}
	}
	if _, page := bert.get("/profile"); strings.Count(page, "/sessions/") != 0 || strings.Contains(page, adminID) {
		t.Error("bert sees somebody else's sessions")
	}
	bert.post("/sessions/"+adminID+"/end", nil)
	bert.post("/sessions/end-others", nil)
	if !signedIn(t, ts.URL, admin.c) || !signedIn(t, ts.URL, anna.c) {
		t.Error("bert signed somebody else out")
	}
	// Nor does a new password of one sign another out, or change theirs.
	tok, _, _ := approveAccount(t, ts.URL, bert.c, bert.csrf, "methods/password/password", managerPassword)
	if r, _ := bert.post("/profile/methods/password/password", url.Values{"password": {"password-bert"}, "password2": {"password-bert"}, "approval": {tok}}); !strings.Contains(loc(r), "notice=password") {
		t.Fatalf("bert's password: %s", loc(r))
	}
	if !signedIn(t, ts.URL, admin.c) || !signedIn(t, ts.URL, anna.c) {
		t.Error("bert's new password signed somebody else out")
	}
	signInAs(t, ts, "admin", serverPassword)
	signInAs(t, ts, "anna", managerPassword)
	signInAs(t, ts, "bert", "password-bert")

	// Databases: open for who opened them only.
	anna.post("/db/lab/login", url.Values{"password": {"password-lab"}})
	if !dbOpen(t, ts.URL, anna.c, "lab") || dbOpen(t, ts.URL, bert.c, "lab") || dbOpen(t, ts.URL, admin.c, "lab") {
		t.Error("a database is open for the wrong users")
	}
	// Anna's passkey opens it for her only.
	if st, out := serverSlot(t, ts.URL, anna.c, anna.csrf, "lab", phone); st != 200 {
		t.Fatalf("anna's passkey for lab: %v", out)
	}
	if st, _, raw := postJSON(t, bert.c, ts.URL+"/db/lab/webauthn/login/begin", bert.csrf, "", nil); st != http.StatusNotFound {
		t.Errorf("bert is asked for anna's passkey: %d %s", st, raw)
	}
	c := browser(ts)
	passkeySignIn(t, ts.URL, c, phone)
	if !dbOpen(t, ts.URL, c, "lab") {
		t.Error("anna's passkey does not open lab")
	}
	c = browser(ts)
	passkeySignIn(t, ts.URL, c, mac)
	if dbOpen(t, ts.URL, c, "lab") {
		t.Error("the administrator's passkey opened lab")
	}
	bert.post("/db/lab/login", url.Values{"password": {"password-lab"}})
	if _, page := bert.get("/db/lab/methods"); !strings.Contains(page, ">anna</span>") {
		t.Error("the unlock method does not say whose passkey it is")
	}
	if st, _, raw := postJSON(t, bert.c, ts.URL+"/db/lab/webauthn/confirm/begin", bert.csrf, "", nil); st == 200 && len(allowedIDs(t, raw)) != 0 {
		t.Error("bert can confirm with anna's passkey")
	}

	// The administrator removes it: it neither signs in nor opens lab.
	if r, _ := admin.post("/users/"+ua.ID+"/passkeys/remove", url.Values{"password": {serverPassword}}); r.StatusCode != 422 {
		t.Errorf("no passkey picked: %d", r.StatusCode)
	}
	kp, _ := srv.passkeys.ByCredential(phone.id)
	admin.post("/users/"+ua.ID+"/passkeys/remove", url.Values{"password": {serverPassword}, "key": {kp.ID, ka.ID}})
	if srv.passkeys.Count(ua.ID) != 0 || srv.passkeys.Count(auth.AdministratorID) != 1 {
		t.Error("removed the wrong passkeys")
	}
	if st, _ := passkeySignIn(t, ts.URL, browser(ts), phone); st != http.StatusUnauthorized {
		t.Errorf("a removed passkey signed in: %d", st)
	}
}

// TestDeactivatedPasskey: a passkey signs no deactivated user in.
func TestDeactivatedPasskey(t *testing.T) {
	ts, srv := newWebAuthnServer(t)
	admin := adminBrowser(t, ts)
	u, anna := newManager(t, srv, admin, "anna")
	k := newSoftKey(true, false)
	addServerPasskey(t, ts.URL, anna.c, anna.csrf, k, "Mac", managerPassword)
	admin.post("/users/"+u.ID+"/deactivate", nil)
	// It is no guess either: others at this address can still sign in.
	for range 6 {
		if st, out := passkeySignIn(t, ts.URL, browser(ts), k); st != http.StatusForbidden {
			t.Fatalf("deactivated: %d %v", st, out)
		}
	}
	signInAs(t, ts, "admin", serverPassword)
	// A session that slipped through ends with its first request.
	ss, token := srv.auth.Create(auth.Login{User: u.ID, Name: "anna", Method: "test"})
	c := browser(ts)
	req, _ := http.NewRequest("GET", ts.URL+"/", nil)
	req.AddCookie(&http.Cookie{Name: authCookie, Value: token})
	if r, _ := c.Do(req); r.StatusCode != http.StatusSeeOther || loc(r) != "/login" {
		t.Errorf("session of a deactivated user: %d %s", r.StatusCode, loc(r))
	}
	for _, i := range srv.auth.List() {
		if i.ID == ss.ID {
			t.Error("the session is still there")
		}
	}
}

// TestLoginLimitPerAddress: with a login of their own, nobody gets more
// guesses at the administrator's password.
func TestLoginLimitPerAddress(t *testing.T) {
	ts, srv := newTestServer(t)
	admin := adminBrowser(t, ts)
	newManager(t, srv, admin, "anna")
	for i := range 5 {
		if _, page := tryLogin(t, ts, "admin", "guess"); !strings.Contains(page, "Wrong username or password") {
			t.Fatalf("guess %d", i)
		}
		if i < 4 {
			signInAs(t, ts, "anna", managerPassword)
		}
	}
	if c, _ := tryLogin(t, ts, "admin", serverPassword); c != nil {
		t.Error("own logins gave more guesses")
	}
}

// TestManagerStartPage: beyond the names, the start page tells a manager
// only about the databases they have open.
func TestManagerStartPage(t *testing.T) {
	ts, srv := newTestServer(t)
	admin := adminBrowser(t, ts)
	for _, n := range []string{"lab", "secret"} {
		admin.post("/", url.Values{"name": {n}, "password": {"password-lab"}, "password2": {"password-lab"}})
	}
	_, anna := newManager(t, srv, admin, "anna")
	srv.stats.cur = &statsData{DBs: []dbStats{
		{Name: "lab", Label: "lab", Total: 3, Status: map[string]int{"valid": 3}, Keys: map[string]int{"RSA": 3}},
		{Name: "secret", Label: "secret", Total: 40, Status: map[string]int{"expired": 40}, Keys: map[string]int{"Ed25519": 40}},
	}}
	total := func(a as) string {
		_, page := a.get("/")
		if m := regexp.MustCompile(`class="donut-total"[^>]*>(\d+)<`).FindStringSubmatch(page); m != nil {
			return m[1]
		}
		return ""
	}
	if n := total(admin); n != "43" {
		t.Errorf("the administrator sees %q certificates", n)
	}
	if n := total(anna); n != "" {
		t.Errorf("with no database open, a manager sees %q certificates", n)
	}
	if _, page := anna.get("/"); !strings.Contains(page, "secret") {
		t.Error("the names are missing")
	}
	anna.post("/db/lab/login", url.Values{"password": {"password-lab"}})
	if n := total(anna); n != "3" {
		t.Errorf("with lab open, a manager sees %q certificates", n)
	}
}

// TestSessionUser: the browser learns who is signed in, so that a page
// does not stay when somebody else signs in over it.
func TestSessionUser(t *testing.T) {
	ts, srv := newTestServer(t)
	admin := adminBrowser(t, ts)
	u, anna := newManager(t, srv, admin, "anna")
	for a, id := range map[as]string{admin: auth.AdministratorID, anna: u.ID} {
		if _, page := a.get("/profile"); !strings.Contains(page, `data-user="`+id+`"`) {
			t.Error("the page does not say whose it is")
		}
		if _, state := a.get("/session"); !strings.Contains(state, `"user":"`+id+`"`) {
			t.Errorf("session state: %s", state)
		}
	}
}
