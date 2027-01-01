package web

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/mailsvb/openkca/internal/audit"
	"github.com/mailsvb/openkca/internal/auth"
)

// rawKeyRE finds message keys that have no text.
var rawKeyRE = regexp.MustCompile(`\[[a-z]+(\.[a-z_-]+)+\]`)

func (a as) page(path string) string {
	a.t.Helper()
	r, p := a.get(path)
	if r.StatusCode != http.StatusOK {
		a.t.Fatalf("%s: %d %s", path, r.StatusCode, loc(r))
	}
	if m := rawKeyRE.FindString(p); m != "" {
		a.t.Errorf("%s shows the message key %s", path, m)
	}
	return p
}

// change sends a form of the profile, approved with the password pw.
func (a as) change(action, pw string, v url.Values) (*http.Response, string) {
	a.t.Helper()
	tok, st, out := approveAccount(a.t, a.ts.URL, a.c, a.csrf, action, pw)
	if tok == "" {
		a.t.Fatalf("%s: %d %v", action, st, out)
	}
	if v == nil {
		v = url.Values{}
	}
	v.Set("approval", tok)
	return a.post("/profile/"+action, v)
}

func (a as) newCode(pw string) string {
	a.t.Helper()
	_, p := a.change(actBackupCode, pw, nil)
	m := codeRE.FindStringSubmatch(p)
	if m == nil {
		a.t.Fatal("no backup code shown")
	}
	return m[1]
}

// withCode signs a fresh browser in with a backup code.
func withCode(a as, name, code string) (as, string) {
	a.t.Helper()
	b := as{t: a.t, ts: a.ts, c: browser(a.ts)}
	r, p := b.post("/login", url.Values{"method": {"backup_code"}, "username": {name}, "code": {code}})
	if loc(r) == "/profile/restore" {
		m := csrfRE.FindStringSubmatch(b.page("/profile/restore"))
		if m == nil {
			a.t.Fatal("no token")
		}
		b.csrf = m[1]
	}
	return b, loc(r) + p
}

// keySignIn signs a fresh browser in with a security key.
func keySignIn(t *testing.T, a as, name string, k *softKey) (as, int, map[string]any) {
	t.Helper()
	b := as{t: t, ts: a.ts, c: browser(a.ts)}
	st, out, raw := postJSON(t, b.c, a.ts.URL+"/login/key/begin", "", "application/x-www-form-urlencoded", []byte(url.Values{"username": {name}}.Encode()))
	if st != http.StatusOK {
		return b, st, out
	}
	// A key that is not asked for answers all the same.
	raw = regexp.MustCompile(`"allowCredentials":\[[^\]]*\]`).ReplaceAll(raw, []byte(`"allowCredentials":[{"type":"public-key","id":"`+b64u(k.id)+`"}]`))
	st, out, _ = postJSON(t, b.c, a.ts.URL+"/login/key/finish", "", "application/json", k.get(t, raw))
	return b, st, out
}

func TestAccountRestoreWithPassword(t *testing.T) {
	events, err := audit.OpenServer(context.Background(), t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer events.Close()
	ts, srv := newTestServer(t, func(c *Config) {
		c.Audit = events
		c.WebAuthn = WebAuthnConfig{RPID: testRPID, Origins: []string{testOrigin}}
	})
	approveAll(ts)
	admin := adminBrowser(t, ts)
	_, anna := newManager(t, srv, admin, "anna")
	phone := newSoftKey(true, false)
	addServerPasskey(t, ts.URL, admin.c, admin.csrf, phone, "Old phone", serverPassword)
	admin.post("/", url.Values{"name": {"wa"}, "password": {"password1"}, "password2": {"password1"}})
	admin.post("/db/wa/login", url.Values{"password": {"password1"}})
	if st, _ := serverSlot(t, ts.URL, admin.c, admin.csrf, "wa", phone); st != http.StatusOK {
		t.Fatal("the passkey for the database")
	}
	_, p := admin.post("/db/wa/methods/backup-code", nil)
	dbCode := codeRE.FindStringSubmatch(p)[1]

	// Only the account menu says so, not the dashboard itself.
	if p := admin.page("/"); !strings.Contains(p, `<div class="status-alert status-warn" data-alert="account-nobackup">`) {
		t.Error("the account menu does not say that the account has no backup code")
	} else if strings.Count(p, "Your account has no backup code yet.") != 1 {
		t.Error("the dashboard repeats the notice of the account menu")
	}
	if p := (as{t: t, ts: ts, c: browser(ts)}).page("/login"); strings.Contains(p, "backup_code") {
		t.Error("the login offers backup codes nobody has")
	}
	code := admin.newCode(serverPassword)
	if p := admin.page("/"); strings.Contains(p, `data-alert="account-nobackup"`) {
		t.Error("the notice stays with a backup code")
	}
	for name, c := range map[string]string{"admin": "AAAAA-AAAAA-AAAAA-AAAAA-AAAAAA", "nobody": code, "anna": code} {
		if _, p := withCode(admin, name, c); !strings.Contains(p, "Wrong username or backup code.") {
			t.Errorf("%s: signed in, or told what was wrong", name)
		}
	}

	for range 2 { // leaving keeps everything
		b, l := withCode(admin, "admin", code)
		if l != "/profile/restore" {
			t.Fatalf("backup code: %s", l)
		}
		b.post("/logout", nil)
	}
	b, _ := withCode(admin, " ADMIN", strings.ToLower(code))
	p = b.page("/profile/restore")
	for _, want := range []string{"data-restore-removed", "Old phone", `action="/profile/restore"`, `value="passkey"`, `value="security_key"`, `action="/logout"`} {
		if !strings.Contains(p, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	for _, not := range []string{"/db/", `href="/users"`, `id="reauth"`, `name="label" value="Password"`} {
		if strings.Contains(p, not) {
			t.Errorf("the page has %s", not)
		}
	}
	for e, v := range map[string]url.Values{"mismatch": {"password": {"password-a"}, "password2": {"password-b"}}, "short": {"password": {"short"}, "password2": {"short"}}} {
		if r, _ := b.post("/profile/restore", v); loc(r) != "/profile/restore?error="+e {
			t.Fatalf("%s: %s", e, loc(r))
		}
		if !strings.Contains(b.page("/profile/restore?error="+e), `role="alert"`) {
			t.Errorf("%s is not shown", e)
		}
	}
	if !signedIn(t, ts.URL, admin.c) {
		t.Fatal("signed out before the restore was finished")
	}

	r, _ := b.post("/profile/restore", url.Values{"password": {"password-new"}, "password2": {"password-new"}})
	if loc(r) != "/profile/restore/done" {
		t.Fatalf("restore: %s", loc(r))
	}
	p = b.page("/profile/restore/done")
	m := codeRE.FindStringSubmatch(p)
	if m == nil || m[1] == code || !strings.Contains(p, "Old phone") {
		t.Fatal("the new backup code is not shown")
	}
	if r, _ := b.get("/profile/restore/done"); loc(r) != "/profile" {
		t.Error("the code is shown twice")
	}
	if p := b.page("/profile"); strings.Contains(p, "Old phone") {
		t.Error("the old passkey is still listed")
	}

	// Every other browser is signed out, other users are not.
	if signedIn(t, ts.URL, admin.c) || !signedIn(t, ts.URL, anna.c) {
		t.Error("the wrong browsers are signed out")
	}
	if c, _ := tryLogin(t, ts, "admin", serverPassword); c != nil {
		t.Error("the old password works")
	}
	if st, _ := passkeySignIn(t, ts.URL, browser(ts), phone); st == http.StatusOK {
		t.Error("the old passkey works")
	}
	srv.srvLimit.Reset(auth.ClientKey("127.0.0.1"))
	if _, l := withCode(admin, "admin", code); !strings.Contains(l, "Wrong username or backup code.") {
		t.Error("the used code works")
	}
	again := signInAs(t, ts, "admin", "password-new")

	// The database did not change: its password and its own backup code work,
	// and the passkey is marked.
	if r, _ := again.post("/db/wa/login", url.Values{"password": {"password1"}}); loc(r) != "/db/wa/" {
		t.Fatalf("the database's password: %s", loc(r))
	}
	if p := again.page("/db/wa/methods"); !strings.Contains(p, "removed from the server login") || strings.Count(p, `class="clickrow"`) != 3 {
		t.Error("the database's unlock methods changed")
	}
	again.post("/db/wa/logout", nil)
	// Nor does restoring the database change the account.
	if r, _ := again.post("/db/wa/login", url.Values{"method": {"backup_code"}, "code": {dbCode}}); loc(r) != "/db/wa/restore" {
		t.Fatalf("the database's backup code: %s", loc(r))
	}
	before := srv.users.Admin()
	again.page("/profile") // only the database is held
	if r, _ := again.post("/db/wa/restore", url.Values{"label": {"New"}, "password": {"password3"}, "password2": {"password3"}}); loc(r) != "/db/wa/restore/done" {
		t.Fatalf("restoring the database: %s", loc(r))
	}
	if after := srv.users.Admin(); after.PasswordHash != before.PasswordHash || after.BackupCode.ID != before.BackupCode.ID {
		t.Error("restoring the database changed the account")
	}
	if _, l := withCode(admin, "admin", m[1]); l != "/profile/restore" {
		t.Errorf("the new code: %s", l)
	}

	list, _ := events.List(context.Background(), audit.Filter{})
	for _, want := range []string{"server.backup_code|admin (password)|created", "server.login|admin (backup code)|backup code",
		"server.restore|admin (backup code)|new password; every other sign-in method removed", "server.login_failed|unknown|backup code: wrong backup code for admin"} {
		if !slices.ContainsFunc(list, func(e audit.Event) bool { return e.Action+"|"+e.Actor+"|"+e.Detail == want }) {
			t.Errorf("the audit log lacks %s", want)
		}
	}
	for _, e := range list {
		if strings.Contains(e.Detail, code) || strings.Contains(e.Detail, m[1]) {
			t.Error("a backup code is in the audit log")
		}
	}
}

// TestAccountWithoutPassword: restoring with a passkey or security key
// leaves an account without a password, which works everywhere.
func TestAccountWithoutPassword(t *testing.T) {
	for _, typ := range []string{auth.TypePasskey, auth.TypeSecurityKey} {
		t.Run(typ, func(t *testing.T) {
			ts, srv := newWebAuthnServer(t)
			admin := adminBrowser(t, ts)
			b, _ := withCode(admin, "admin", admin.newCode(serverPassword))
			k := newSoftKey(typ == auth.TypePasskey, false)
			st, _, raw := postJSON(t, b.c, ts.URL+"/profile/webauthn/register/begin", b.csrf, "application/x-www-form-urlencoded",
				[]byte(url.Values{"type": {typ}, "label": {"Key"}}.Encode()))
			if st != http.StatusOK {
				t.Fatalf("begin: %d %s", st, raw)
			}
			st, out, raw := postJSON(t, b.c, ts.URL+"/profile/webauthn/register/finish", b.csrf, "application/json", k.create(t, raw))
			if st != http.StatusOK || out["redirect"] != "/profile/restore/done" {
				t.Fatalf("finish: %d %s", st, raw)
			}
			b.page("/profile/restore/done")
			u := srv.users.Admin()
			if u.PasswordHash != "" || len(u.Keys) != 1 || u.Keys[0].Type != typ {
				t.Fatalf("after the restore: %+v", u)
			}
			id := u.Keys[0].ID

			// It signs in again and approves changes.
			var a as
			if typ == auth.TypePasskey {
				a = as{t: t, ts: ts, c: browser(ts)}
				st, out = passkeySignIn(t, ts.URL, a.c, k)
			} else {
				a, st, out = keySignIn(t, admin, "Admin", k)
			}
			if st != http.StatusOK || out["redirect"] != "/" {
				t.Fatalf("sign-in: %d %v", st, out)
			}
			a.csrf = a.csrfNow()
			p := a.page("/profile")
			for _, not := range []string{`id="reauth-pw"`, `id="session-pw"`} {
				if strings.Contains(p, not) {
					t.Errorf("a password is asked for: %s", not)
				}
			}
			if strings.Contains(p, "data-session-key") != (typ == auth.TypeSecurityKey) {
				t.Error("signing in again over the page")
			}
			approve := func(action string) string {
				t.Helper()
				_, _, raw := postJSON(t, a.c, ts.URL+"/profile/webauthn/confirm/begin", a.csrf, "application/x-www-form-urlencoded", []byte(url.Values{"approve": {action}}.Encode()))
				st, out, _ := postJSON(t, a.c, ts.URL+"/profile/webauthn/confirm/finish", a.csrf, "application/json", k.get(t, raw))
				if st != http.StatusOK {
					t.Fatalf("approve %s: %d %v", action, st, out)
				}
				return out["approval"].(string)
			}
			if r, _ := a.post("/profile/methods/"+id+"/remove", nil); !strings.Contains(loc(r), "error=last_login") {
				t.Errorf("the last way to sign in: %s", loc(r))
			}
			if r, _ := a.post("/profile/methods/"+id+"/rename", url.Values{"label": {"My key"}, "approval": {approve("methods/" + id + "/rename")}}); !strings.Contains(loc(r), "notice=renamed") {
				t.Errorf("rename: %s", loc(r))
			}
			// A password again, and then without the key.
			if r, _ := a.post("/profile/methods/password", url.Values{"password": {"password-new"}, "password2": {"password-new"}, "approval": {approve(actAddPassword)}}); !strings.Contains(loc(r), "notice=added") {
				t.Fatalf("add a password: %s", loc(r))
			}
			if !strings.Contains(a.page("/profile"), "My key") {
				t.Error("the new name is not shown")
			}
			if r, _ := a.change("methods/password/remove", "password-new", nil); !strings.Contains(loc(r), "notice=removed") {
				t.Errorf("remove the password beside a key: %s", loc(r))
			}
			a.post("/profile/methods/password", url.Values{"password": {"password-new"}, "password2": {"password-new"}, "approval": {approve(actAddPassword)}})
			if r, _ := a.change("methods/"+id+"/remove", "password-new", nil); !strings.Contains(loc(r), "notice=removed") {
				t.Errorf("remove the key beside a password: %s", loc(r))
			}
		})
	}
}

// TestAccountRestoreHolds tries every route behind the login in a session
// that has to restore its account: all but those of the restore lead back.
func TestAccountRestoreHolds(t *testing.T) {
	ts, _ := newWebAuthnServer(t)
	admin := adminBrowser(t, ts)
	b, _ := withCode(admin, "admin", admin.newCode(serverPassword))
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	login := map[string]bool{ // requireLogin or requireAccountRestore
		"POST /logout": true, "POST /session/extend": true, "POST /session/lock": true, "GET /profile/restore": true, "POST /profile/restore": true,
		"POST /profile/webauthn/register/begin": true, "POST /profile/webauthn/register/finish": true, "POST /profile/webauthn/register/abort": true,
	}
	open := []string{"/static/", "/login", "/welcome", "GET /session\"", "GET /sessions\"", "GET /passkeys\"", "HealthPath", "PathPrefix", "TermsPath", "bindPath", "refreshPath"}
	param := regexp.MustCompile(`\{[^}]*\}`)
	n := 0
	for _, line := range strings.Split(string(src), "\n") {
		if !strings.Contains(line, "m.HandleFunc(\"") && !strings.Contains(line, "m.Handle(\"") {
			continue
		}
		m := regexp.MustCompile(`"((GET|POST) (/[^"]*)?)"(?:\+base\+"([^"]*)")?`).FindStringSubmatch(line)
		if m == nil || slices.ContainsFunc(open, func(o string) bool { return strings.Contains(line, o) }) {
			continue
		}
		path := m[3] + m[4]
		if strings.HasSuffix(path, "/new/") {
			path += "est"
		}
		if login[m[2]+" "+path] {
			continue
		}
		n++
		path = param.ReplaceAllString(strings.ReplaceAll(path, "{$}", ""), "1")
		var r *http.Response
		if m[2] == "GET" {
			r, _ = b.get(path)
		} else {
			r, _ = b.post(path, nil)
		}
		if r.StatusCode != http.StatusSeeOther || loc(r) != "/profile/restore" {
			t.Errorf("%s %s: %d %s", m[2], path, r.StatusCode, loc(r))
		}
	}
	if n < 100 {
		t.Fatalf("only %d routes tried", n)
	}
	if st, out, _ := postJSON(t, b.c, ts.URL+"/profile/auth", b.csrf, "", nil); st != http.StatusForbidden || out["error"] == nil {
		t.Errorf("script: %d %v", st, out)
	}
}

// TestAccountRestoreGone: a code replaced elsewhere ends the session it
// began, and one that got through changes nothing.
func TestAccountRestoreGone(t *testing.T) {
	ts, srv := newTestServer(t)
	admin := adminBrowser(t, ts)
	b, _ := withCode(admin, "admin", admin.newCode(serverPassword))
	admin.newCode(serverPassword)
	if signedIn(t, ts.URL, b.c) || strings.HasPrefix(func() string { r, _ := b.get("/profile/restore"); return loc(r) }(), "/profile") {
		t.Error("the session goes on")
	}
	code := admin.newCode(serverPassword)
	b, _ = withCode(admin, "admin", code)
	if err := srv.users.RemoveBackupCode(auth.AdministratorID); err != nil {
		t.Fatal(err)
	}
	r, p := b.post("/profile/restore", url.Values{"password": {"password-new"}, "password2": {"password-new"}})
	if r.StatusCode != http.StatusForbidden || !strings.Contains(p, "Nothing was changed") {
		t.Errorf("%d %s", r.StatusCode, loc(r))
	}
	signInAs(t, ts, "admin", serverPassword)
}

// TestSecurityKeyLogin: a security key signs in with the username, and
// asking for one tells nothing about users.
func TestSecurityKeyLogin(t *testing.T) {
	ts, srv := newWebAuthnServer(t)
	approveAll(ts)
	admin := adminBrowser(t, ts)
	u, anna := newManager(t, srv, admin, "anna")
	guest := as{t: t, ts: ts, c: browser(ts)}
	if p := guest.page("/login"); strings.Contains(p, "data-key-login") {
		t.Error("offered although nobody has one")
	}
	if _, st, _ := keySignIn(t, admin, "anna", newSoftKey(false, false)); st != http.StatusNotFound {
		t.Errorf("without any security key: %d", st)
	}
	k := newSoftKey(false, false)
	if st, out := addAccountKey(t, ts.URL, anna.c, anna.csrf, k, auth.TypeSecurityKey, "YubiKey", managerPassword); st != http.StatusOK {
		t.Fatalf("add: %d %v", st, out)
	}
	if p := guest.page("/login"); !strings.Contains(p, "data-key-login") || strings.Contains(p, "data-passkey-login") {
		t.Error("the login page")
	}
	anna.page("/profile")

	options := func(name string) (int, string) {
		st, _, raw := postJSON(t, browser(ts), ts.URL+"/login/key/begin", "", "application/x-www-form-urlencoded", []byte(url.Values{"username": {name}}.Encode()))
		// All but the challenge and the IDs.
		return st, regexp.MustCompile(`"(challenge|id)":"[^"]*"`).ReplaceAllString(string(raw), "")
	}
	_, real := options("anna")
	// The made-up keys are one or, for every fourth name, two; which names
	// have two differs from server to server.
	same, names := 0, []string{"admin"}
	for i := range 40 {
		names = append(names, fmt.Sprintf("nobody%d", i))
	}
	for _, name := range names {
		st, got := options(name)
		if st != http.StatusOK {
			t.Fatalf("%s: %d", name, st)
		}
		if got == real {
			same++
		}
	}
	if same < len(names)/4 {
		t.Errorf("the answer differs for users without a security key, %d of %d are alike: %s", same, len(names), real)
	}
	if st, _ := options(" "); st != http.StatusBadRequest {
		t.Errorf("without a username: %d", st)
	}

	// Anna's key opens her databases as a passkey does.
	admin.post("/", url.Values{"name": {"wa"}, "password": {"password1"}, "password2": {"password1"}})
	anna.post("/db/wa/login", url.Values{"password": {"password1"}})
	if st, out := serverSlot(t, ts.URL, anna.c, anna.csrf, "wa", k); st != http.StatusOK {
		t.Fatalf("for a database: %d %v", st, out)
	}
	b, st, out := keySignIn(t, admin, "anna", k)
	if st != http.StatusOK || out["redirect"] != "/db/wa/" || !dbOpen(t, ts.URL, b.c, "wa") {
		t.Fatalf("sign-in: %d %v", st, out)
	}
	if !strings.Contains(b.page("/profile"), `security key &#34;YubiKey&#34;`) {
		t.Error("the session does not say how it began")
	}
	for name, k := range map[string]*softKey{"admin": k, "nobody": k, "anna": newSoftKey(false, false)} {
		if _, st, out := keySignIn(t, admin, name, k); st != http.StatusUnauthorized || out["error"] != "The security key or passkey was not accepted." {
			t.Errorf("%s: %d %v", name, st, out)
		}
	}
	admin.post("/users/"+u.ID+"/deactivate", nil)
	if _, st, _ := keySignIn(t, admin, "anna", k); st != http.StatusForbidden {
		t.Errorf("deactivated: %d", st)
	}
	admin.post("/users/"+u.ID+"/activate", url.Values{"password": {serverPassword}})

	// A reset takes everything away; the link sets up something new.
	code := anna.t.Name() // no code yet
	if _, l := withCode(admin, "anna", code); l == "/profile/restore" {
		t.Error("signed in without a code")
	}
	a := signInAs(t, ts, "anna", managerPassword)
	code = a.newCode(managerPassword)
	a.change("methods/password/remove", managerPassword, nil)
	keyID := srv.passkeys.List(u.ID)[0].ID
	if r, p := admin.post("/users/"+u.ID+"/passkeys/remove", url.Values{"password": {serverPassword}, "key": {keyID}}); r.StatusCode != http.StatusConflict || !strings.Contains(p, "Reset sign-in") {
		t.Errorf("removed the last way to sign in: %d", r.StatusCode)
	}
	admin.page("/users/" + u.ID)
	_, p := admin.post("/users/"+u.ID+"/reset", url.Values{"password": {serverPassword}})
	m := linkRE.FindStringSubmatch(p)
	if m == nil {
		t.Fatal("no link")
	}
	if x, _ := srv.users.ByID(u.ID); x.Logins() != 0 || x.BackupCode != nil || signedIn(t, ts.URL, a.c) {
		t.Errorf("after the reset: %+v", x)
	}
	srv.srvLimit.Reset(auth.ClientKey("127.0.0.1"))
	if _, st, _ := keySignIn(t, admin, "anna", k); st == http.StatusOK {
		t.Error("the security key works after the reset")
	}
	if _, l := withCode(admin, "anna", code); l == "/profile/restore" {
		t.Error("the backup code works after the reset")
	}
	admin.page("/users/" + u.ID)
	admin.page("/users")
	g := as{t: t, ts: ts, c: browser(ts)}
	g.post("/welcome", url.Values{"token": {m[2]}})
	g.csrf = csrfRE.FindStringSubmatch(g.page("/profile/restore"))[1]
	nk := newSoftKey(true, false)
	_, _, raw := postJSON(t, g.c, ts.URL+"/profile/webauthn/register/begin", g.csrf, "application/x-www-form-urlencoded", []byte("type=passkey&label=Phone"))
	if st, out, _ := postJSON(t, g.c, ts.URL+"/profile/webauthn/register/finish", g.csrf, "application/json", nk.create(t, raw)); st != http.StatusOK || out["redirect"] != "/" {
		t.Fatalf("one-time link with a passkey: %d %v", st, out)
	}
	if x, _ := srv.users.ByID(u.ID); x.Logins() != 1 || x.PasswordHash != "" || x.Invited() || x.BackupCode != nil {
		t.Errorf("after the link: %+v", x)
	}
	if st, _ := passkeySignIn(t, ts.URL, browser(ts), nk); st != http.StatusOK {
		t.Errorf("the new passkey: %d", st)
	}
}
