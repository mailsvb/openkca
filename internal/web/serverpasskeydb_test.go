package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/mailsvb/openkca/internal/session"
)

// prfEval returns the PRF salt for every credential that assertion
// options ask for, nil without.
func prfEval(t *testing.T, raw []byte) []byte {
	t.Helper()
	var opts protocol.CredentialAssertion
	if err := json.Unmarshal(raw, &opts); err != nil {
		t.Fatalf("assertion options %s: %v", raw, err)
	}
	if opts.Response.Extensions.PRF == nil {
		return nil
	}
	return opts.Response.Extensions.PRF.Eval.First
}

// allowedIDs lists the credential IDs assertion options allow.
func allowedIDs(t *testing.T, raw []byte) []string {
	t.Helper()
	var opts protocol.CredentialAssertion
	if err := json.Unmarshal(raw, &opts); err != nil {
		t.Fatalf("assertion options %s: %v", raw, err)
	}
	var ids []string
	for _, c := range opts.Response.AllowedCredentials {
		ids = append(ids, b64u(c.CredentialID))
	}
	return ids
}

// dbOpen reports whether the browser has a session on database name.
func dbOpen(t *testing.T, ts string, c *http.Client, name string) bool {
	t.Helper()
	r, err := c.Get(ts + "/db/" + name + "/methods")
	if err != nil {
		t.Fatal(err)
	}
	body(t, r)
	return r.StatusCode == http.StatusOK
}

// serverSlot adds the server passkey k to database name; it returns the
// status of the step that failed (or of the finish) and its answer.
func serverSlot(t *testing.T, ts string, c *http.Client, csrf, name string, k *softKey) (int, map[string]any) {
	t.Helper()
	st, out, raw := postJSON(t, c, ts+"/db/"+name+"/webauthn/server/begin", csrf, "", nil)
	if st != http.StatusOK {
		return st, out
	}
	st, out, _ = postJSON(t, c, ts+"/db/"+name+"/webauthn/server/finish", csrf, "application/json", k.get(t, raw))
	return st, out
}

func TestServerPasskeyOpensDatabases(t *testing.T) {
	ts, srv := newWebAuthnServer(t)
	c := browser(ts)
	csrf := login(t, ts, c)
	form := func(path string, v url.Values) *http.Response {
		t.Helper()
		v.Set("csrf", csrf)
		r, err := c.PostForm(ts.URL+path, v)
		if err != nil {
			t.Fatal(err)
		}
		body(t, r)
		return r
	}
	mac, other := newSoftKey(true, false), newSoftKey(true, false)
	for label, k := range map[string]*softKey{"Mac": mac, "Other": other} {
		if st, out := addServerPasskey(t, ts.URL, c, csrf, k, label, serverPassword); st != http.StatusOK {
			t.Fatalf("add %s: %d %v", label, st, out)
		}
	}
	salt := srv.passkeys.PRFSalt()

	// Every server passkey login asks for the PRF output for the salt.
	for _, q := range []string{"", "?mediation=conditional"} {
		_, _, raw := postJSON(t, browser(ts), ts.URL+"/login/passkey/begin"+q, "", "", nil)
		if !bytes.Equal(prfEval(t, raw), salt) {
			t.Fatalf("login%s asks for no PRF output for the salt: %s", q, raw)
		}
	}

	for _, name := range []string{"alpha", "beta"} {
		form("/", url.Values{"name": {name}, "password": {"password1"}, "password2": {"password1"}})
	}
	// Adding one needs a confirmed session.
	session.ConfirmFor = 0
	form("/db/beta/login", url.Values{"password": {"password1"}})
	session.ConfirmFor = 2 * time.Minute
	if st, _ := serverSlot(t, ts.URL, c, csrf, "beta", mac); st != http.StatusForbidden {
		t.Fatalf("server passkey without confirmation: %d", st)
	}
	form("/db/beta/login", url.Values{"password": {"password1"}})
	if st, out := serverSlot(t, ts.URL, c, csrf, "beta", mac); st != http.StatusOK || !strings.Contains(out["redirect"].(string), "notice=added") {
		t.Fatalf("server passkey for beta: %d %v", st, out)
	}
	form("/db/alpha/login", url.Values{"password": {"password1"}})
	r, _ := c.Get(ts.URL + "/db/alpha/methods")
	if page := body(t, r); !strings.Contains(page, `data-kind="server-passkey"`) || strings.Contains(page, "removed from the server login") {
		t.Fatal("no server passkey card on the methods page")
	}
	for _, k := range []*softKey{mac, other} {
		if st, out := serverSlot(t, ts.URL, c, csrf, "alpha", k); st != http.StatusOK {
			t.Fatalf("server passkey for alpha: %d %v", st, out)
		}
	}
	// Each passkey once.
	if st, _ := serverSlot(t, ts.URL, c, csrf, "alpha", mac); st != http.StatusConflict {
		t.Fatalf("every server passkey added, begin: %d", st)
	}
	r, _ = c.Get(ts.URL + "/db/alpha/methods")
	page := body(t, r)
	if !strings.Contains(page, `data-type="server_passkey"`) || !strings.Contains(page, ">Mac</a>") || !strings.Contains(page, ">Other</a>") {
		t.Fatal("server passkeys not listed")
	}
	// Not in the database's Signal list: they belong to the server login.
	if sig := pageSignal(t, page); sig != nil {
		for _, id := range acceptedIDs(t, sig) {
			if id == b64u(mac.id) || id == b64u(other.id) {
				t.Fatal("server passkey in the database's signal")
			}
		}
	}

	// A passkey without PRF is refused, and stays out.
	old := newSoftKey(true, false)
	if st, out := addServerPasskey(t, ts.URL, c, csrf, old, "Old", serverPassword); st != http.StatusOK {
		t.Fatalf("add old: %d %v", st, out)
	}
	old.noPRF = true
	if st, out := serverSlot(t, ts.URL, c, csrf, "beta", old); st != http.StatusUnprocessableEntity || !strings.Contains(out["error"].(string), "PRF") {
		t.Fatalf("server passkey without PRF: %d %v", st, out)
	}

	// One gesture: Mac opens both databases, Other only alpha (and goes
	// there).
	b := browser(ts)
	if st, out := passkeySignIn(t, ts.URL, b, mac); st != http.StatusOK || out["redirect"] != "/" {
		t.Fatalf("sign-in with Mac: %d %v", st, out)
	}
	if !dbOpen(t, ts.URL, b, "alpha") || !dbOpen(t, ts.URL, b, "beta") {
		t.Fatal("Mac did not open both databases")
	}
	b = browser(ts)
	if st, out := passkeySignIn(t, ts.URL, b, other); st != http.StatusOK || out["redirect"] != "/db/alpha/" {
		t.Fatalf("sign-in with Other: %d %v", st, out)
	}
	if !dbOpen(t, ts.URL, b, "alpha") || dbOpen(t, ts.URL, b, "beta") {
		t.Fatal("Other opened the wrong databases")
	}
	// No PRF output: signed in, databases locked.
	b = browser(ts)
	if st, out := passkeySignIn(t, ts.URL, b, old); st != http.StatusOK || out["redirect"] != "/" {
		t.Fatalf("sign-in without PRF: %d %v", st, out)
	}
	if !signedIn(t, ts.URL, b) || dbOpen(t, ts.URL, b, "alpha") || dbOpen(t, ts.URL, b, "beta") {
		t.Fatal("a login without PRF output opened a database")
	}
	// A rate limited database stays locked.
	for range 5 {
		srv.dbLimit.Fail("beta")
	}
	b = browser(ts)
	passkeySignIn(t, ts.URL, b, mac)
	if !dbOpen(t, ts.URL, b, "alpha") || dbOpen(t, ts.URL, b, "beta") {
		t.Fatal("a rate limited database was opened")
	}
	srv.dbLimit.Reset("beta")

	// The database's own dialog takes the server passkey too, after a
	// login with the password.
	p := browser(ts)
	pcsrf := login(t, ts, p)
	st, _, raw := postJSON(t, p, ts.URL+"/db/alpha/webauthn/login/begin", pcsrf, "", nil)
	if st != http.StatusOK || !strings.Contains(strings.Join(allowedIDs(t, raw), " "), b64u(mac.id)) {
		t.Fatalf("database login begin: %d %s", st, raw)
	}
	st, out, _ := postJSON(t, p, ts.URL+"/db/alpha/webauthn/login/finish", pcsrf, "application/json", mac.get(t, raw))
	if st != http.StatusOK || out["redirect"] != "/db/alpha/" || !dbOpen(t, ts.URL, p, "alpha") {
		t.Fatalf("database login with the server passkey: %d %v", st, out)
	}
	st, _, raw = postJSON(t, p, ts.URL+"/db/alpha/webauthn/confirm/begin", pcsrf, "", nil)
	if st != http.StatusOK {
		t.Fatalf("confirm begin: %d %s", st, raw)
	}
	if st, out, _ := postJSON(t, p, ts.URL+"/db/alpha/webauthn/confirm/finish", pcsrf, "application/json", other.get(t, raw)); st != http.StatusOK {
		t.Fatalf("confirm with the server passkey: %d %v", st, out)
	}
	// A database passkey added next to them is not excluded by them.
	st, _, raw = postJSON(t, p, ts.URL+"/db/alpha/webauthn/register/begin", pcsrf, "application/x-www-form-urlencoded",
		[]byte(url.Values{"type": {"passkey"}, "label": {"Phone"}}.Encode()))
	if st != http.StatusOK || bytes.Contains(raw, []byte(b64u(mac.id))) {
		t.Fatalf("register begin excludes a server passkey: %d %s", st, raw)
	}
	phone := newSoftKey(true, false)
	if st, out, _ := postJSON(t, p, ts.URL+"/db/alpha/webauthn/register/finish", pcsrf, "application/json", phone.create(t, raw)); st != http.StatusOK {
		t.Fatalf("database passkey next to server passkeys: %d %v", st, out)
	}
	// It opens the database in a ceremony that also allows the server
	// passkeys.
	q := browser(ts)
	qcsrf := login(t, ts, q)
	_, _, raw = postJSON(t, q, ts.URL+"/db/alpha/webauthn/login/begin", qcsrf, "", nil)
	if st, out, _ := postJSON(t, q, ts.URL+"/db/alpha/webauthn/login/finish", qcsrf, "application/json", phone.get(t, raw)); st != http.StatusOK || !dbOpen(t, ts.URL, q, "alpha") {
		t.Fatalf("database passkey login next to server passkeys: %d %v", st, out)
	}

	// Removed from the server login: it opens nothing any more, and the
	// method says so.
	k, _ := srv.passkeys.ByCredential(mac.id)
	form("/passkeys/"+k.ID+"/delete", url.Values{"password": {serverPassword}})
	if st, _ := passkeySignIn(t, ts.URL, browser(ts), mac); st != http.StatusUnauthorized {
		t.Fatalf("removed passkey signed in: %d", st)
	}
	st, _, raw = postJSON(t, p, ts.URL+"/db/beta/webauthn/login/begin", pcsrf, "", nil)
	if st != http.StatusOK {
		t.Fatalf("beta login begin: %d %s", st, raw)
	}
	if st, _, _ := postJSON(t, p, ts.URL+"/db/beta/webauthn/login/finish", pcsrf, "application/json", mac.get(t, raw)); st != http.StatusUnauthorized {
		t.Fatalf("removed server passkey opened beta: %d", st)
	}
	srv.dbLimit.Reset("beta")
	r, _ = c.Get(ts.URL + "/db/alpha/methods")
	if page := body(t, r); !strings.Contains(page, "removed from the server login") {
		t.Fatal("orphaned server passkey not marked")
	}
}

// TestServerPasskeyCardOff: without server passkeys the Create overlay
// says why the kind cannot be added, and begin refuses.
func TestServerPasskeyCardOff(t *testing.T) {
	ts, _ := newWebAuthnServer(t)
	c := browser(ts)
	csrf := login(t, ts, c)
	for _, path := range []string{"/", "/db/solo/login"} {
		v := url.Values{"name": {"solo"}, "password": {"password1"}, "password2": {"password1"}, "csrf": {csrf}}
		r, err := c.PostForm(ts.URL+path, v)
		if err != nil {
			t.Fatal(err)
		}
		body(t, r)
	}
	r, _ := c.Get(ts.URL + "/db/solo/methods")
	page := body(t, r)
	if !strings.Contains(page, `purpose-off" aria-disabled="true" data-kind="server-passkey"`) ||
		!strings.Contains(page, `class="icon-button purpose-why" data-why="The server login has no passkey yet.`) {
		t.Fatal("server passkey card not disabled without server passkeys")
	}
	if st, _, _ := postJSON(t, c, ts.URL+"/db/solo/webauthn/server/begin", csrf, "", nil); st != http.StatusNotFound {
		t.Fatalf("begin without server passkeys: %d", st)
	}
}
