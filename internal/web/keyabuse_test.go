package web

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/mailsvb/openkca/internal/audit"
	"github.com/mailsvb/openkca/internal/auth"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/store"
	"github.com/mailsvb/openkca/internal/vault"
)

// keyFixture is a server whose administrator has a passkey and a security
// key, and a database, open in their browser, that opens with the passkey and
// with two keys of its own.
type keyFixture struct {
	as
	srv          *Server
	logs         *logBuffer
	passkey, key *softKey // the administrator's
	dbKey, lazy  *softKey // of the database; lazy needs a second touch when added
}

func newKeyFixture(t *testing.T) *keyFixture {
	t.Helper()
	events, err := audit.OpenServer(t.Context(), t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { events.Close() })
	ts, srv := newTestServer(t, func(c *Config) {
		c.WebAuthn = WebAuthnConfig{RPID: testRPID, Origins: []string{testOrigin}}
		c.Audit = events
	})
	approveAll(ts)
	fx := &keyFixture{as: adminBrowser(t, ts), srv: srv, logs: captureLog(srv),
		passkey: newSoftKey(true, false), key: newSoftKey(false, false), dbKey: newSoftKey(false, false), lazy: newSoftKey(true, true)}
	fx.ok(addAccountKey(t, ts.URL, fx.c, fx.csrf, fx.passkey, auth.TypePasskey, "Mac", serverPassword))
	fx.ok(addAccountKey(t, ts.URL, fx.c, fx.csrf, fx.key, auth.TypeSecurityKey, "YubiKey", serverPassword))
	fx.post("/", url.Values{"name": {"wa"}, "password": {"password1"}, "password2": {"password1"}})
	fx.openDB()
	fx.ok(serverSlot(t, ts.URL, fx.c, fx.csrf, "wa", fx.passkey))
	fx.ok(fx.addDBKey(fx.dbKey, "Desk key"))
	return fx
}

func (fx *keyFixture) ok(st int, out map[string]any) {
	fx.t.Helper()
	if st != http.StatusOK {
		fx.t.Fatalf("%d %v", st, out)
	}
}

func (fx *keyFixture) openDB() {
	fx.t.Helper()
	if r, _ := fx.post("/db/wa/login", url.Values{"password": {"password1"}}); loc(r) != "/db/wa/" {
		fx.t.Fatalf("the database does not open: %s", loc(r))
	}
}

// send posts to path with the administrator's browser, or with another one.
func (fx *keyFixture) send(c *http.Client, path, ctype string, payload []byte) (int, map[string]any, []byte) {
	fx.t.Helper()
	return postJSON(fx.t, c, fx.ts.URL+path, fx.csrf, ctype, payload)
}

const formType, jsonType = "application/x-www-form-urlencoded", "application/json"

func (fx *keyFixture) addDBKey(k *softKey, label string) (int, map[string]any) {
	fx.t.Helper()
	st, out, raw := fx.send(fx.c, "/db/wa/webauthn/register/begin", formType, []byte(url.Values{"type": {"security_key"}, "label": {label}}.Encode()))
	if st != http.StatusOK {
		return st, out
	}
	st, out, _ = fx.send(fx.c, "/db/wa/webauthn/register/finish", jsonType, k.create(fx.t, raw))
	return st, out
}

// unlimited forgets every failed attempt.
func (fx *keyFixture) unlimited() {
	fx.srv.srvLimit = auth.NewLimiter(5, time.Minute)
	fx.srv.dbLimit = auth.NewLimiter(5, time.Minute)
	fx.srv.keyLimit = auth.NewLimiter(5, time.Minute)
}

// sql changes the file of the database behind the server's back.
func (fx *keyFixture) sql(stmts ...string) {
	fx.t.Helper()
	d, err := sql.Open("sqlite", "file:"+filepath.Join(fx.srv.store.Dir, "wa.okca")+"?_pragma=busy_timeout(5000)")
	if err != nil {
		fx.t.Fatal(err)
	}
	defer d.Close()
	for _, s := range stmts {
		if _, err := d.Exec(s); err != nil {
			fx.t.Fatalf("%s: %v", s, err)
		}
	}
}

// methods are the names of the database's unlock methods.
func (fx *keyFixture) methods() string {
	fx.t.Helper()
	h, err := fx.srv.store.Acquire(context.Background(), "wa")
	if err != nil {
		fx.t.Fatal(err)
	}
	defer h.Release()
	ms, err := h.Methods(context.Background())
	if err != nil {
		fx.t.Fatal(err)
	}
	var l []string
	for _, m := range ms {
		l = append(l, m.Label)
	}
	slices.Sort(l) // they are listed by their last use
	return strings.Join(l, ", ")
}

// keys are the names of the administrator's passkeys and security keys.
func (fx *keyFixture) keys() string {
	var l []string
	for _, k := range fx.srv.passkeys.List(auth.AdministratorID) {
		l = append(l, k.Label)
	}
	return strings.Join(l, ", ")
}

// serverEvents are the actions in the server's audit log, newest first.
func (fx *keyFixture) serverEvents() []string {
	fx.t.Helper()
	l, err := fx.srv.cfg.Audit.List(context.Background(), audit.Filter{})
	if err != nil {
		fx.t.Fatal(err)
	}
	var names []string
	for _, e := range l {
		names = append(names, e.Action)
	}
	return names
}

func (fx *keyFixture) logged(texts ...string) {
	fx.t.Helper()
	for _, w := range texts {
		if !strings.Contains(fx.logs.String(), w) {
			fx.t.Errorf("no %q in the log", w)
		}
	}
}

// impostor is a key that knows everything about k but its private key.
func impostor(k *softKey) *softKey {
	e := *k
	e.priv, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return &e
}

var ceremonyChallengeRE = regexp.MustCompile(`"challenge":"[^"]*"`)

// replayed gives the options of a ceremony another challenge, as an answer
// has that was recorded earlier.
func replayed(raw []byte) []byte {
	return ceremonyChallengeRE.ReplaceAll(raw, []byte(`"challenge":"`+strings.Repeat("A", 43)+`"`))
}

// ceremonyCase is one way to use a passkey or security key.
type ceremonyCase struct {
	name string
	// begin starts it in a browser, which then finishes it at finish.
	begin  func() (c *http.Client, status int, raw []byte)
	finish string
	key    *softKey
	adds   bool // a new key: the answer is a registration
	// What a wrong answer and one that cannot be read get.
	wrong, unreadable int
}

func (fx *keyFixture) ceremonies() []ceremonyCase {
	t := fx.t
	anonymous := func(path, form string) func() (*http.Client, int, []byte) {
		return func() (*http.Client, int, []byte) {
			c := browser(fx.ts)
			st, _, raw := fx.send(c, path, formType, []byte(form))
			return c, st, raw
		}
	}
	signedIn := func(path, form string) func() (*http.Client, int, []byte) {
		return func() (*http.Client, int, []byte) {
			st, _, raw := fx.send(fx.c, path, formType, []byte(form))
			return fx.c, st, raw
		}
	}
	return []ceremonyCase{
		{"passkey login", anonymous("/login/passkey/begin", ""), "/login/passkey/finish", fx.passkey, false, 401, 401},
		{"security key login", anonymous("/login/key/begin", "username=admin"), "/login/key/finish", fx.key, false, 401, 401},
		{"new account key", func() (*http.Client, int, []byte) {
			tok, st, out := approveAccount(t, fx.ts.URL, fx.c, fx.csrf, "methods/key", serverPassword)
			if tok == "" {
				t.Fatalf("%d %v", st, out)
			}
			return signedIn("/profile/webauthn/register/begin", url.Values{"type": {"passkey"}, "label": {"New"}, "approval": {tok}}.Encode())()
		}, "/profile/webauthn/register/finish", newSoftKey(true, false), true, 400, 400},
		{"passkey upgrade", func() (*http.Client, int, []byte) {
			c := browser(fx.ts)
			csrf := login(t, fx.ts, c)
			st, _, raw := postJSON(t, c, fx.ts.URL+"/passkeys/upgrade/begin", csrf, "", nil)
			return withCSRF(c, csrf), st, raw
		}, "/passkeys/upgrade/finish", newSoftKey(true, false), true, 400, 400},
		{"account passkey for a database", func() (*http.Client, int, []byte) {
			fx.sql("DELETE FROM unlock_methods WHERE type='server_passkey'")
			return signedIn("/db/wa/webauthn/server/begin", "")()
		}, "/db/wa/webauthn/server/finish", fx.passkey, false, 401, 400},
		{"database login", signedIn("/db/wa/webauthn/login/begin", ""), "/db/wa/webauthn/login/finish", fx.dbKey, false, 401, 401},
		{"confirmation", signedIn("/db/wa/webauthn/confirm/begin", "approve=methods/password"), "/db/wa/webauthn/confirm/finish", fx.dbKey, false, 401, 401},
		{"new database key", signedIn("/db/wa/webauthn/register/begin", "type=security_key&label=New"), "/db/wa/webauthn/register/finish", newSoftKey(false, false), true, 400, 400},
		{"second touch", func() (*http.Client, int, []byte) {
			_, st, raw := signedIn("/db/wa/webauthn/register/begin", "type=passkey&label=Phone")()
			if st != http.StatusOK {
				return fx.c, st, raw
			}
			st, out, raw := fx.send(fx.c, "/db/wa/webauthn/register/finish", jsonType, fx.lazy.create(t, raw))
			if a, ok := out["assert"]; ok {
				raw, _ = json.Marshal(a)
			}
			return fx.c, st, raw
		}, "/db/wa/webauthn/register/prf", fx.lazy, false, 400, 400},
	}
}

// withCSRF is a browser that sends csrf instead of the administrator's.
func withCSRF(c *http.Client, csrf string) *http.Client {
	n := *c
	n.Transport = csrfTransport{csrf, c.Transport}
	return &n
}

type csrfTransport struct {
	csrf string
	next http.RoundTripper
}

func (t csrfTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("X-CSRF-Token", t.csrf)
	return t.next.RoundTrip(r)
}

// TestCeremonyAbuse answers every kind of request for a key wrongly. Nobody
// gets in, nothing is added, and no answer works twice or late.
func TestCeremonyAbuse(t *testing.T) {
	fx := newKeyFixture(t)
	for _, tt := range fx.ceremonies() {
		t.Run(tt.name, func(t *testing.T) {
			answer := func(k *softKey, raw []byte) []byte {
				if tt.adds {
					return k.create(t, raw)
				}
				return k.get(t, raw)
			}
			elsewhere := *tt.key
			elsewhere.origin = "https://ca.example.org.evil.example"
			insecure := *tt.key
			insecure.origin = "http://" + testRPID
			cases := map[string]struct {
				answer func(raw []byte) []byte
				want   int
			}{
				"replayed":   {func(raw []byte) []byte { return answer(tt.key, replayed(raw)) }, tt.wrong},
				"phished":    {func(raw []byte) []byte { return answer(&elsewhere, raw) }, tt.wrong},
				"plain HTTP": {func(raw []byte) []byte { return answer(&insecure, raw) }, tt.wrong},
				"not JSON":   {func([]byte) []byte { return []byte("key please") }, tt.unreadable},
				"empty":      {func([]byte) []byte { return []byte("{}") }, tt.unreadable},
				"too large":  {func([]byte) []byte { return bytes.Repeat([]byte(" "), 65<<10) }, tt.unreadable},
			}
			if !tt.adds {
				cases["another private key"] = struct {
					answer func(raw []byte) []byte
					want   int
				}{func(raw []byte) []byte { return answer(impostor(tt.key), raw) }, tt.wrong}
			}
			for what, a := range cases {
				fx.unlimited()
				c, st, raw := tt.begin()
				if st != http.StatusOK {
					t.Fatalf("begin: %d %s", st, raw)
				}
				keys, methods := fx.keys(), fx.methods()
				st, out, _ := fx.send(c, tt.finish, jsonType, a.answer(raw))
				if st != a.want || out["error"] == nil || out["redirect"] != nil || out["approval"] != nil {
					t.Errorf("%s: %d %v, want %d", what, st, out, a.want)
				}
				if c != fx.c && c.Transport == fx.c.Transport && signedIn(t, fx.ts.URL, c) {
					t.Errorf("%s: signed in", what)
				}
				if k, m := fx.keys(), fx.methods(); k != keys || m != methods {
					t.Errorf("%s: the keys are now %s and %s", what, k, m)
				}
				// The ceremony is over: the right answer is too late.
				if st, out, _ := fx.send(c, tt.finish, jsonType, answer(tt.key, raw)); st != http.StatusBadRequest || out["redirect"] != nil {
					t.Errorf("the right answer after %s: %d %v", what, st, out)
				}
			}

			// Expired.
			c, _, raw := tt.begin()
			fx.srv.ceremonies.mu.Lock()
			for _, ce := range fx.srv.ceremonies.m {
				ce.expires = time.Now().Add(-time.Second)
			}
			fx.srv.ceremonies.mu.Unlock()
			if st, out, _ := fx.send(c, tt.finish, jsonType, answer(tt.key, raw)); st != http.StatusBadRequest || out["redirect"] != nil {
				t.Errorf("expired: %d %v", st, out)
			}
		})
	}
	// The failed ones are in the audit logs.
	failed := 0
	for _, e := range fx.serverEvents() {
		if e == "server.login_failed" {
			failed++
		}
	}
	if failed != 14 {
		t.Errorf("%d failed logins in the audit log, want 14", failed)
	}
	if n := len(fx.dbEvents("database.unlock_failed")); n != 14 {
		t.Errorf("%d failed attempts in the database's audit log, want 14", n)
	}
}

// dbEvents are the entries of the database's audit log with this action.
func (fx *keyFixture) dbEvents(action string) (l []string) {
	fx.t.Helper()
	h, err := fx.srv.store.Acquire(context.Background(), "wa")
	if err != nil {
		fx.t.Fatal(err)
	}
	defer h.Release()
	entries, err := h.DB.AuditLog(context.Background(), 0, 0, 1000)
	if err != nil {
		fx.t.Fatal(err)
	}
	for _, e := range entries {
		if e.Action == action {
			l = append(l, e.Detail)
		}
	}
	return l
}

// TestCeremonySweep: what nobody finishes does not stay in memory.
func TestCeremonySweep(t *testing.T) {
	var c ceremonies
	c.putFor("old", &ceremony{}, -time.Second)
	c.put("new", &ceremony{})
	c.sweep()
	if len(c.m) != 1 || c.take("new") == nil {
		t.Errorf("left %v", c.m)
	}
}

// TestKeyRateLimits: after five wrong attempts not even the right key works,
// until the minute is over.
func TestKeyRateLimits(t *testing.T) {
	fx := newKeyFixture(t)
	client := auth.ClientKey("127.0.0.1")
	exhaust := func(l *auth.Limiter, key string) {
		for l.Take(key) {
		}
	}
	for _, tt := range fx.ceremonies() {
		switch tt.name {
		case "passkey login", "security key login", "database login", "confirmation":
		default:
			continue
		}
		fx.unlimited()
		c, _, raw := tt.begin()
		exhaust(fx.srv.srvLimit, client)
		exhaust(fx.srv.dbLimit, "wa")
		exhaust(fx.srv.keyLimit, fx.srv.dbs.Look(fx.srv.auth.Look(fx.token()).ID, "wa").ID)
		if st, out, _ := fx.send(c, tt.finish, jsonType, tt.key.get(t, raw)); st != http.StatusTooManyRequests || out["redirect"] != nil || out["approval"] != nil {
			t.Errorf("%s: %d %v", tt.name, st, out)
		}
		if tt.name != "confirmation" { // which only counts answers
			if _, st, raw := tt.begin(); st != http.StatusTooManyRequests {
				t.Errorf("%s starts: %d %s", tt.name, st, raw)
			}
		}
	}
	// A database someone is guessing at does not open with the login.
	fx.unlimited()
	exhaust(fx.srv.dbLimit, "wa")
	b := browser(fx.ts)
	if st, out := passkeySignIn(t, fx.ts.URL, b, fx.passkey); st != http.StatusOK || out["redirect"] != "/" || dbOpen(t, fx.ts.URL, b, "wa") {
		t.Errorf("sign-in: %d %v", st, out)
	}

	// Wrong passwords: the check stops before and behind the queue.
	fx.unlimited()
	exhaust(fx.srv.srvLimit, client)
	r := httptest.NewRequest(http.MethodPost, "/login", nil)
	r.RemoteAddr = "127.0.0.1:1"
	never := func() bool { t.Error("checked"); return true }
	if key, st := fx.srv.limitedCheck(r, "", never); st != http.StatusTooManyRequests || key != "login.error.ratelimit" {
		t.Errorf("blocked: %d %s", st, key)
	}
	fx.unlimited()
	for range 30 {
		fx.srv.srvAll.Fail("") // someone is guessing
	}
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	if key, st := fx.srv.limitedCheck(r.WithContext(gone), "", never); st != http.StatusTooManyRequests || key != "login.error.busy" {
		t.Errorf("gave up waiting: %d %s", st, key)
	}
	// Four others fail while this one waits.
	go func() {
		time.Sleep(slowLogin / 4)
		for fx.srv.srvLimit.Take(client) {
		}
	}()
	if key, st := fx.srv.limitedCheck(r, "", never); st != http.StatusTooManyRequests || key != "login.error.ratelimit" {
		t.Errorf("overtaken: %d %s", st, key)
	}
}

// token is the administrator's session token.
func (fx *keyFixture) token() string {
	u, _ := url.Parse(fx.ts.URL)
	r := httptest.NewRequest(http.MethodGet, "https://x/", nil)
	for _, c := range fx.c.Jar.Cookies(u) {
		r.AddCookie(c)
	}
	return sessionToken(r)
}

// TestClonedKey: a signature counter that goes back is in the logs.
func TestClonedKey(t *testing.T) {
	fx := newKeyFixture(t)
	for range 3 {
		fx.ok(passkeySignIn(t, fx.ts.URL, browser(fx.ts), fx.passkey))
	}
	clone := *fx.passkey
	clone.count = 0
	fx.ok(passkeySignIn(t, fx.ts.URL, browser(fx.ts), &clone))
	fx.logged("signature counter went backwards")
	if !slices.Contains(fx.serverEvents(), "server.passkey_clone_warning") {
		t.Errorf("audit log: %v", fx.serverEvents())
	}

	use := func(k *softKey) int {
		_, _, raw := fx.send(fx.c, "/db/wa/webauthn/confirm/begin", formType, nil)
		st, _, _ := fx.send(fx.c, "/db/wa/webauthn/confirm/finish", jsonType, k.get(t, raw))
		return st
	}
	for range 3 {
		if st := use(fx.dbKey); st != http.StatusOK {
			t.Fatal(st)
		}
	}
	clone = *fx.dbKey
	clone.count = 0
	use(&clone)
	if l := fx.dbEvents("method.clone_warning"); len(l) != 1 || l[0] != "Desk key" {
		t.Errorf("the database's audit log: %v", l)
	}
}

// TestWrongKeyKind: a passkey is not taken for a security key, and somebody
// else's key not for one's own, even if the browser was asked for it.
func TestWrongKeyKind(t *testing.T) {
	fx := newKeyFixture(t)
	fx.ok(addServerPasskey(t, fx.ts.URL, fx.c, fx.csrf, newSoftKey(true, false), "Other", serverPassword))
	owner := fx.srv.users.Admin()
	u := fx.srv.serverUser(owner)
	opts, data, err := fx.srv.webauthn.BeginLogin(u, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(opts)
	check := func(k *softKey, user string) error {
		r := httptest.NewRequest(http.MethodPost, "/login/key/finish", bytes.NewReader(k.get(t, raw)))
		_, _, _, err := fx.srv.verifySecurityKey(r, &ceremony{data: *data, user: user})
		return err
	}
	if err := check(fx.key, owner.ID); err != nil {
		t.Errorf("the security key: %v", err)
	}
	if err := check(fx.passkey, owner.ID); err == nil || !strings.Contains(err.Error(), "not a security key") {
		t.Errorf("the passkey: %v", err)
	}
	if err := check(fx.key, ""); err == nil || !strings.Contains(err.Error(), "no such user") {
		t.Errorf("nobody's: %v", err)
	}
}

// TestDatabaseForgery: the account's passkey opens a database on its login
// page, too, but only with its private key, and a key the database does not
// have opens nothing.
func TestDatabaseForgery(t *testing.T) {
	fx := newKeyFixture(t)
	tt := fx.ceremonies()[5]
	use := func(k *softKey, meanwhile ...string) (int, map[string]any) {
		t.Helper()
		_, _, raw := tt.begin()
		fx.sql(meanwhile...)
		st, out, _ := fx.send(fx.c, tt.finish, jsonType, k.get(t, raw))
		return st, out
	}
	if st, out := use(impostor(fx.passkey)); st != http.StatusUnauthorized || out["redirect"] != nil {
		t.Errorf("another private key: %d %v", st, out)
	}
	fx.ok(use(fx.passkey))
	if st, out := use(fx.dbKey, "DELETE FROM unlock_methods WHERE type='security_key'"); st != http.StatusUnauthorized || out["redirect"] != nil {
		t.Errorf("removed: %d %v", st, out)
	}
}

// TestKeysRemovedMeanwhile: what was there when a request began may be gone
// when the answer comes.
func TestKeysRemovedMeanwhile(t *testing.T) {
	fx := newKeyFixture(t)
	remove := func(label string) {
		t.Helper()
		for _, k := range fx.srv.passkeys.List(auth.AdministratorID) {
			if k.Label == label {
				if _, err := fx.srv.passkeys.Remove(k.User, k.ID); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	// The database still has the passkey; the account does not.
	_, _, raw := fx.send(fx.c, "/db/wa/webauthn/login/begin", "", nil)
	b := browser(fx.ts)
	_, _, login := fx.send(b, "/login/passkey/begin", "", nil)
	kb := browser(fx.ts)
	_, _, keyLogin := fx.send(kb, "/login/key/begin", formType, []byte("username=admin"))
	remove("Mac")
	if st, out, _ := fx.send(fx.c, "/db/wa/webauthn/login/finish", jsonType, fx.passkey.get(t, raw)); st != http.StatusUnauthorized {
		t.Errorf("the database: %d %v", st, out)
	}
	fx.logged(errServerPasskeyGone.Error())
	// Nobody has a passkey any more.
	if st, out, _ := fx.send(b, "/login/passkey/finish", jsonType, fx.passkey.get(t, login)); st != http.StatusBadRequest || signedIn(t, fx.ts.URL, b) {
		t.Errorf("the login: %d %v", st, out)
	}
	remove("YubiKey")
	if st, out, _ := fx.send(kb, "/login/key/finish", jsonType, fx.key.get(t, keyLogin)); st != http.StatusBadRequest || signedIn(t, fx.ts.URL, kb) {
		t.Errorf("the login with a security key: %d %v", st, out)
	}

	// The database itself is gone.
	_, _, raw = fx.send(fx.c, "/db/wa/webauthn/login/begin", "", nil)
	fx.post("/db/wa/logout", nil)
	file := filepath.Join(fx.srv.store.Dir, "wa.okca")
	if err := os.Rename(file, file+".away"); err != nil {
		t.Fatal(err)
	}
	if st, out, _ := fx.send(fx.c, "/db/wa/webauthn/login/finish", jsonType, fx.dbKey.get(t, raw)); st != http.StatusNotFound || out["error"] == nil {
		t.Errorf("without its file: %d %v", st, out)
	}
	if st, out, _ := fx.send(fx.c, "/db/wa/webauthn/login/begin", "", nil); st != http.StatusNotFound || out["error"] == nil {
		t.Errorf("without its file: %d %v", st, out)
	}
	if fx.srv.dbLimit.Blocked("wa") {
		t.Error("that counts as an attempt")
	}
}

// TestKeyRequests: what is wrong with the request itself.
func TestKeyRequests(t *testing.T) {
	fx := newKeyFixture(t)
	form := func(v ...string) []byte {
		q := url.Values{}
		for i := 0; i < len(v); i += 2 {
			q.Set(v[i], v[i+1])
		}
		return []byte(q.Encode())
	}
	approved := func() string {
		tok, _, _ := approveAccount(t, fx.ts.URL, fx.c, fx.csrf, "methods/key", serverPassword)
		return tok
	}
	const account, database = "/profile/webauthn/register/begin", "/db/wa/webauthn/register/begin"
	long := strings.Repeat("x", 65)
	for name, tt := range map[string]struct {
		path string
		form []byte
		want int
		text string
	}{
		"kind":                 {account, form("type", "backup_code", "label", "x"), 400, ""},
		"no name":              {account, form("type", "passkey", "label", " "), 400, ""},
		"long name":            {account, form("type", "passkey", "label", long), 400, ""},
		"name in use":          {account, form("type", "passkey", "label", "mac", "approval", approved()), 409, ""},
		"not approved":         {account, form("type", "passkey", "label", "x"), 403, ""},
		"wrong approval":       {account, form("type", "passkey", "label", "x", "approval", "abc"), 403, ""},
		"database, kind":       {database, form("type", "password", "label", "x"), 400, ""},
		"database, no name":    {database, form("type", "passkey", "label", " "), 400, ""},
		"database, long name":  {database, form("type", "passkey", "label", long), 400, ""},
		"approval for nothing": {"/db/wa/webauthn/confirm/begin", form("approve", "methods/none/remove"), 404, ""},
		"no such database":     {"/db/none/webauthn/login/begin", nil, 404, ""},
	} {
		if st, out, _ := fx.send(fx.c, tt.path, formType, tt.form); st != tt.want || out["error"] == nil || out["publicKey"] != nil {
			t.Errorf("%s: %d %v", name, st, out)
		}
	}
	// Only JSON: another site's form cannot send it.
	for _, tt := range fx.ceremonies()[:2] {
		c, _, raw := tt.begin()
		if st, _, _ := fx.send(c, tt.finish, "text/plain", tt.key.get(t, raw)); st != http.StatusBadRequest || signedIn(t, fx.ts.URL, c) {
			t.Errorf("%s as text: %d", tt.name, st)
		}
	}
	// A browser's own message goes into the log, but not at any length.
	fx.send(fx.c, "/profile/webauthn/register/abort", jsonType, []byte(`{"name":"`+strings.Repeat("N", 300)+`"}`))
	if s := fx.logs.String(); !strings.Contains(s, strings.Repeat("N", 200)) || strings.Contains(s, strings.Repeat("N", 201)) {
		t.Error("a long message is not cut to 200 characters")
	}
	// The page's address does not fit general.webauthn.
	for origin, want := range map[string]string{
		"http://" + testRPID:            "not served over HTTPS",
		"https://other." + testRPID:     "not among general.webauthn.origins",
		"https://evil-" + testRPID:      "not general.webauthn.rp_id or below it",
		"https://[" + testRPID + "/bad": "not among general.webauthn.origins",
	} {
		logs := captureLog(fx.srv)
		r := httptest.NewRequest(http.MethodPost, "/login/passkey/begin", nil)
		r.Header.Set("Origin", origin)
		fx.srv.checkOrigin(r, "login")
		if !strings.Contains(logs.String(), want) {
			t.Errorf("%s: no %q in %s", origin, want, logs)
		}
	}
	if signalJSON(make(chan int)) != "" || signalJSON(nil) != "" {
		t.Error("signal data out of nothing")
	}
	if a := credentialAlgorithm(&webauthn.Credential{PublicKey: []byte("x")}); a != "" {
		t.Errorf("algorithm %q", a)
	}
}

// TestTooManyKeys: accounts and databases have a limit, also when two
// browsers add one at the same time.
func TestTooManyKeys(t *testing.T) {
	fx := newKeyFixture(t)
	account := fx.ceremonies()[2]
	more := func(label string) {
		t.Helper()
		k := newSoftKey(true, false)
		if _, err := fx.srv.passkeys.Add(auth.Passkey{User: auth.AdministratorID, Type: auth.TypePasskey, Label: label, CredentialID: k.id, PublicKey: k.coseKey(t)}); err != nil {
			t.Fatal(err)
		}
	}
	finish := func(tt ceremonyCase, c *http.Client, raw []byte) (int, map[string]any) {
		t.Helper()
		st, out, _ := fx.send(c, tt.finish, jsonType, newSoftKey(true, false).create(t, raw))
		return st, out
	}
	// The name is taken meanwhile.
	c, _, raw := account.begin()
	more("New")
	if st, out := finish(account, c, raw); st != http.StatusUnprocessableEntity || !strings.Contains(fx.logs.String(), auth.ErrPasskeyDuplicate.Error()) {
		t.Errorf("the same name: %d %v", st, out)
	}
	fx.srv.passkeys.Remove(auth.AdministratorID, fx.srv.passkeys.List(auth.AdministratorID)[2].ID)
	c, _, raw = account.begin()
	late := browser(fx.ts) // signed in before, asks for an automatic passkey after
	lateCSRF := login(t, fx.ts, late)
	for i := fx.srv.passkeys.Count(auth.AdministratorID); i < auth.MaxPasskeys; i++ {
		more(fmt.Sprint("Key ", i))
	}
	if st, out := finish(account, c, raw); st != http.StatusUnprocessableEntity || !strings.Contains(fx.logs.String(), auth.ErrPasskeyTooMany.Error()) {
		t.Errorf("one too many meanwhile: %d %v", st, out)
	}
	if _, st, raw := account.begin(); st != http.StatusConflict {
		t.Errorf("one too many: %d %s", st, raw)
	}
	if st, _, raw := postJSON(t, late, fx.ts.URL+"/passkeys/upgrade/begin", lateCSRF, "", nil); st != http.StatusConflict {
		t.Errorf("one too many automatically: %d %s", st, raw)
	}
	if n := fx.srv.passkeys.Count(auth.AdministratorID); n != auth.MaxPasskeys {
		t.Errorf("%d keys", n)
	}

	// The database.
	h, err := fx.srv.store.Acquire(t.Context(), "wa")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release()
	kr := fx.srv.dbs.Look(fx.srv.auth.Look(fx.token()).ID, "wa").Keyring()
	fill := func() {
		t.Helper()
		for i := 0; ; i++ {
			k := newSoftKey(false, false)
			_, err := h.AddWebAuthn(t.Context(), kr, db.UnlockMethod{Type: vault.SlotSecurityKey, Label: fmt.Sprint("Key ", i), CredentialID: k.id,
				PublicKey: k.coseKey(t), PRFSalt: make([]byte, prfSaltLen)}, make([]byte, 32))
			if errors.Is(err, store.ErrTooManyMethods) {
				return
			}
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, i := range []int{4, 7} { // an account passkey, a new key
		tt := fx.ceremonies()[i]
		_, st, raw := tt.begin()
		if st != http.StatusOK {
			t.Fatalf("%s: %d %s", tt.name, st, raw)
		}
		fill()
		answer := fx.passkey.get
		if tt.adds {
			answer = tt.key.create
		}
		if st, out, _ := fx.send(fx.c, tt.finish, jsonType, answer(t, raw)); st != http.StatusUnprocessableEntity || out["error"] == nil {
			t.Errorf("%s, one too many meanwhile: %d %v", tt.name, st, out)
		}
		if _, st, raw := tt.begin(); tt.adds && st != http.StatusConflict {
			t.Errorf("%s, one too many: %d %s", tt.name, st, raw)
		}
		if !tt.adds {
			fill() // begin made room
			if st, _, raw := fx.send(fx.c, "/db/wa/webauthn/server/begin", "", nil); st != http.StatusConflict {
				t.Errorf("%s, one too many: %d %s", tt.name, st, raw)
			}
		}
		fx.sql("DELETE FROM unlock_methods WHERE label LIKE 'Key %'")
	}
}

// TestSamePasskeyTwice: two browsers add the same account passkey to a
// database; it has it once.
func TestSamePasskeyTwice(t *testing.T) {
	fx := newKeyFixture(t)
	fx.sql("DELETE FROM unlock_methods WHERE type='server_passkey'")
	other := adminBrowser(t, fx.ts)
	other.post("/db/wa/login", url.Values{"password": {"password1"}})
	const begin, finish = "/db/wa/webauthn/server/begin", "/db/wa/webauthn/server/finish"
	_, _, first := fx.send(fx.c, begin, "", nil)
	_, _, second := postJSON(t, other.c, fx.ts.URL+begin, other.csrf, "", nil)
	if st, out, _ := fx.send(fx.c, finish, jsonType, fx.passkey.get(t, first)); st != http.StatusOK {
		t.Fatalf("first: %d %v", st, out)
	}
	if st, out, _ := postJSON(t, other.c, fx.ts.URL+finish, other.csrf, jsonType, fx.passkey.get(t, second)); st != http.StatusConflict || out["error"] == nil {
		t.Errorf("second: %d %v", st, out)
	}
	if m := fx.methods(); strings.Count(m, "Mac") != 1 {
		t.Errorf("methods: %s", m)
	}
}

// TestKeysWithoutPRF: a key that cannot open a database is refused with a
// message that says why.
func TestKeysWithoutPRF(t *testing.T) {
	fx := newKeyFixture(t)
	for _, tt := range fx.ceremonies() {
		want := http.StatusUnprocessableEntity
		switch tt.name {
		case "database login", "confirmation":
			want = http.StatusUnauthorized
		case "account passkey for a database", "second touch":
		default:
			continue
		}
		_, st, raw := tt.begin()
		if st != http.StatusOK {
			t.Fatalf("%s: %d %s", tt.name, st, raw)
		}
		methods := fx.methods()
		k := *tt.key
		k.noPRF = true
		st, out, _ := fx.send(fx.c, tt.finish, jsonType, k.get(t, raw))
		if msg, _ := out["error"].(string); st != want || tt.name != "confirmation" && !strings.Contains(msg, "PRF") || fx.methods() != methods {
			t.Errorf("%s: %d %v", tt.name, st, out)
		}
	}
}

// TestKeysStorageFails: the database or the server's files cannot be read or
// written. Nobody gets in and no key is half added.
func TestKeysStorageFails(t *testing.T) {
	const (
		noMethods   = "ALTER TABLE unlock_methods RENAME TO gone"
		methodsBack = "ALTER TABLE gone RENAME TO unlock_methods"
		noSettings  = "ALTER TABLE settings RENAME TO gone"
		settings    = "ALTER TABLE gone RENAME TO settings"
		noInsert    = "CREATE TRIGGER stop BEFORE INSERT ON unlock_methods BEGIN SELECT RAISE(ABORT, 'disk full'); END"
		noAudit     = "CREATE TRIGGER stop BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT, 'disk full'); END"
		start       = "DROP TRIGGER stop"
	)
	fx := newKeyFixture(t)
	all := map[string]ceremonyCase{}
	for _, tt := range fx.ceremonies() {
		all[tt.name] = tt
	}
	answer := func(tt ceremonyCase, raw []byte) []byte {
		if tt.adds {
			return tt.key.create(t, raw)
		}
		return tt.key.get(t, raw)
	}
	for _, x := range []struct{ name, breaks, mends string }{
		{"account passkey for a database", noInsert, start},
		{"database login", noMethods, methodsBack},
		{"database login", noSettings, settings},
		{"database login", noAudit, start},
		{"confirmation", noAudit, start},
		{"confirmation", noSettings, settings},
		{"new database key", noMethods, methodsBack},
		{"new database key", noInsert, start},
		{"second touch", noMethods, methodsBack},
		{"second touch", noInsert, start},
	} {
		tt := all[x.name]
		fx.unlimited()
		_, st, raw := tt.begin()
		if st != http.StatusOK {
			t.Fatalf("%s: %d %s", tt.name, st, raw)
		}
		methods := fx.methods()
		fx.sql(x.breaks)
		st, out, _ := fx.send(fx.c, tt.finish, jsonType, answer(tt, raw))
		fx.sql(x.mends)
		if st < 400 || out["error"] == nil || out["redirect"] != nil || out["approval"] != nil {
			t.Errorf("%s, %s: %d %v", x.name, x.breaks, st, out)
		}
		if m := fx.methods(); m != methods {
			t.Errorf("%s, %s: the methods are now %s", x.name, x.breaks, m)
		}
	}
	for _, x := range []struct {
		name, breaks, mends string
		want                int
	}{
		{"database login", noMethods, methodsBack, http.StatusNotFound}, // like a file that is no database
		{"confirmation", noMethods, methodsBack, http.StatusInternalServerError},
		{"confirmation", noSettings, settings, http.StatusInternalServerError},
		{"new database key", noMethods, methodsBack, http.StatusInternalServerError},
	} {
		fx.sql(x.breaks)
		_, st, raw := all[x.name].begin()
		fx.sql(x.mends)
		if st != x.want {
			t.Errorf("%s starts, %s: %d %s", x.name, x.breaks, st, raw)
		}
	}
	fx.sql(noMethods)
	if st, _, raw := fx.send(fx.c, "/db/wa/webauthn/server/begin", "", nil); st != http.StatusInternalServerError {
		t.Errorf("an account passkey: %d %s", st, raw)
	}
	fx.sql(methodsBack)

	// The library cannot start one: its settings are broken.
	good := fx.srv.webauthn
	late := browser(fx.ts)
	lateCSRF := login(t, fx.ts, late)
	fx.srv.webauthn = &webauthn.WebAuthn{Config: &webauthn.Config{}}
	for _, name := range []string{"passkey login", "security key login", "new account key", "account passkey for a database", "database login", "confirmation", "new database key"} {
		if _, st, raw := all[name].begin(); st != http.StatusInternalServerError || bytes.Contains(raw, []byte("challenge")) {
			t.Errorf("%s with broken settings: %d %s", name, st, raw)
		}
	}
	if st, _, raw := postJSON(t, late, fx.ts.URL+"/passkeys/upgrade/begin", lateCSRF, "", nil); st != http.StatusInternalServerError {
		t.Errorf("automatic passkey with broken settings: %d %s", st, raw)
	}
	fx.srv.webauthn = good
	// Or only the second half of adding a key.
	_, _, raw := all["new database key"].begin()
	fx.srv.webauthn = &webauthn.WebAuthn{Config: &webauthn.Config{RPOrigins: []string{testOrigin}}}
	methods := fx.methods()
	if st, out, _ := fx.send(fx.c, "/db/wa/webauthn/register/finish", jsonType, newSoftKey(false, true).create(t, raw)); st != http.StatusInternalServerError || out["assert"] != nil || fx.methods() != methods {
		t.Errorf("second touch with broken settings: %d %v", st, out)
	}
	fx.srv.webauthn = good
}

// TestKeyAccountStorageFails is the same for the account's own keys.
func TestKeyAccountStorageFails(t *testing.T) {
	fx := newKeyFixture(t)
	all := fx.ceremonies()
	passkeyLogin, newKey := all[0], all[2]
	users := filepath.Join(fx.srv.store.Dir, auth.StateDir, auth.UsersFile)

	// The audit log cannot be written: no key is added, nobody gets in.
	c, _, raw := newKey.begin()
	second := adminBrowser(t, fx.ts)
	tok, _, _ := approveAccount(t, fx.ts.URL, second.c, second.csrf, "methods/key", serverPassword)
	_, _, secondRaw := postJSON(t, second.c, fx.ts.URL+"/profile/webauthn/register/begin", second.csrf, formType,
		[]byte(url.Values{"type": {"passkey"}, "label": {"Second"}, "approval": {tok}}.Encode()))
	b, _, login := passkeyLogin.begin()
	before := fx.keys()
	fx.srv.cfg.Audit.Close()
	if st, out, _ := fx.send(c, newKey.finish, jsonType, newKey.key.create(t, raw)); st != http.StatusInternalServerError || out["redirect"] != nil {
		t.Errorf("without an audit log: %d %v", st, out)
	}
	if k := fx.keys(); k != before {
		t.Errorf("keys after that: %s", k)
	}
	if st, out, _ := fx.send(b, passkeyLogin.finish, jsonType, fx.passkey.get(t, login)); st != http.StatusInternalServerError || signedIn(t, fx.ts.URL, b) {
		t.Errorf("login without an audit log: %d %v", st, out)
	}
	// Nor can the key be taken back: that is in the log at least.
	hide := func() { os.Rename(users, users+".away"); os.Mkdir(users, 0o700) }
	show := func() { os.Remove(users); os.Rename(users+".away", users) }
	log := fx.srv.log
	fx.srv.log = slog.New(onMessage{"writing the server's audit log failed", hide, log.Handler()})
	if st, out, _ := postJSON(t, second.c, fx.ts.URL+newKey.finish, second.csrf, jsonType, newSoftKey(true, false).create(t, secondRaw)); st != http.StatusInternalServerError {
		t.Errorf("without an audit log and users' file: %d %v", st, out)
	}
	fx.srv.log = log
	show()
	fx.logged("saving the server passkeys")
	fx.srv.cfg.Audit = nil

	// The users' file cannot be written.
	c, _, raw = newKey.begin()
	hide()
	if st, out, _ := fx.send(c, newKey.finish, jsonType, newSoftKey(true, false).create(t, raw)); st != http.StatusUnprocessableEntity || out["redirect"] != nil {
		t.Errorf("without the users' file: %d %v", st, out)
	}
	// Keys that are there go on working, also for databases; only their
	// counter is not saved.
	fx.logs = captureLog(fx.srv)
	b = browser(fx.ts)
	if st, out := passkeySignIn(t, fx.ts.URL, b, fx.passkey); st != http.StatusOK || !signedIn(t, fx.ts.URL, b) {
		t.Errorf("login: %d %v", st, out)
	}
	fx.logged("saving the server passkeys")
	for _, tt := range []ceremonyCase{all[4], all[5]} {
		fx.logs = captureLog(fx.srv)
		c, _, raw := tt.begin()
		if st, out, _ := fx.send(c, tt.finish, jsonType, fx.passkey.get(t, raw)); st != http.StatusOK {
			t.Errorf("%s: %d %v", tt.name, st, out)
		}
		fx.logged("saving the server passkeys")
	}
	show()
}

// onMessage is a log that calls do before it writes a message.
type onMessage struct {
	message string
	do      func()
	slog.Handler
}

func (h onMessage) Handle(ctx context.Context, r slog.Record) error {
	if strings.Contains(r.Message, h.message) {
		h.do()
	}
	return h.Handler.Handle(ctx, r)
}

// TestPasskeyLoginLeavesLocked: databases the passkey of the login cannot
// open stay locked, and the log says why.
func TestPasskeyLoginLeavesLocked(t *testing.T) {
	fx := newKeyFixture(t)
	locked := func(what string, k *softKey, want string) {
		t.Helper()
		fx.logs = captureLog(fx.srv)
		b := browser(fx.ts)
		if st, out := passkeySignIn(t, fx.ts.URL, b, k); st != http.StatusOK || out["redirect"] != "/" {
			t.Errorf("%s: %d %v", what, st, out)
		}
		if dbOpen(t, fx.ts.URL, b, "wa") {
			t.Errorf("%s: the database is open", what)
		}
		fx.logged(want)
	}
	b := browser(fx.ts)
	if st, out := passkeySignIn(t, fx.ts.URL, b, fx.passkey); st != http.StatusOK || out["redirect"] != "/db/wa/" || !dbOpen(t, fx.ts.URL, b, "wa") {
		t.Fatalf("it should open: %d %v", st, out)
	}
	other := *fx.passkey
	other.secret = make([]byte, 32)
	locked("another secret", &other, "database not opened")
	if l := fx.dbEvents("database.unlock_failed"); len(l) != 1 || l[0] != "server passkey" {
		t.Errorf("the database's audit log: %v", l)
	}
	fx.sql("UPDATE unlock_methods SET prf_salt=x'00' WHERE type='server_passkey'")
	locked("another salt", fx.passkey, "made for another salt")
	// The databases cannot be listed.
	logs := captureLog(fx.srv)
	dir := fx.srv.store.Dir
	fx.srv.store.Dir = filepath.Join(dir, "none")
	if opened := fx.openAll(); len(opened) != 0 || !strings.Contains(logs.String(), "listing the databases failed") {
		t.Errorf("without the data folder: %v\n%s", opened, logs)
	}
	fx.srv.store.Dir = dir
}

// openAll does what a login with the passkey does with the databases.
func (fx *keyFixture) openAll() []string {
	k := fx.srv.passkeys.List(auth.AdministratorID)[0]
	r := httptest.NewRequest(http.MethodPost, "/login/passkey/finish", nil)
	return fx.srv.openWithServerPasskey(r, fx.srv.auth.Look(fx.token()), &k, make([]byte, 32))
}

// TestKeysOff: without rp_id every way to use a key is closed.
func TestKeysOff(t *testing.T) {
	ts, _ := newTestServer(t)
	approveAll(ts)
	admin := adminBrowser(t, ts)
	admin.post("/", url.Values{"name": {"wa"}, "password": {"password1"}, "password2": {"password1"}})
	admin.post("/db/wa/login", url.Values{"password": {"password1"}})
	for _, p := range []string{"/login/passkey", "/login/key", "/profile/webauthn/register", "/passkeys/upgrade", "/db/wa/webauthn/server",
		"/db/wa/webauthn/login", "/db/wa/webauthn/confirm", "/db/wa/webauthn/register"} {
		if st, out, _ := postJSON(t, admin.c, ts.URL+p+"/begin", admin.csrf, formType, []byte("username=admin&type=passkey&label=x")); st != http.StatusNotFound || out["error"] == nil {
			t.Errorf("%s/begin: %d %v", p, st, out)
		}
		if st, out, _ := postJSON(t, admin.c, ts.URL+p+"/finish", admin.csrf, jsonType, []byte("{}")); st != http.StatusBadRequest || out["error"] == nil {
			t.Errorf("%s/finish: %d %v", p, st, out)
		}
	}
}
