package web

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/mailsvb/openkca/internal/session"
)

// TestLoginFormLimit: the server login reads no more than a password
// needs, and nothing from a client that is rate limited. A larger multipart
// form must not end up in the system temp folder.
func TestLoginFormLimit(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	ts, srv := newTestServer(t)
	c := client(t, ts)
	const part = "--x\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a\"\r\n\r\n"
	spooled := func() (n int64) {
		filepath.Walk(tmp, func(_ string, fi os.FileInfo, err error) error {
			if err == nil && !fi.IsDir() {
				n += fi.Size()
			}
			return nil
		})
		return n
	}
	send := func() (sent int, seen int64) {
		pr, pw := io.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer pw.Close()
			fmt.Fprint(pw, part)
			b := make([]byte, 1<<20)
			for range 64 {
				n, err := pw.Write(b)
				sent += n
				if err != nil {
					return
				}
				seen = max(seen, spooled())
			}
			fmt.Fprint(pw, "\r\n--x--\r\n")
		}()
		r, _ := http.NewRequest("POST", ts.URL+"/login", pr)
		r.Header.Set("Content-Type", "multipart/form-data; boundary=x")
		if res, err := c.Do(r); err == nil {
			if res.StatusCode == http.StatusSeeOther {
				t.Error("signed in")
			}
			res.Body.Close()
		}
		pr.Close()
		<-done
		return sent, seen
	}
	for _, blocked := range []bool{false, true} {
		if blocked {
			for range srv.srvLimit.Max {
				srv.srvLimit.Fail("127.0.0.1")
			}
		}
		if sent, seen := send(); seen != 0 || sent == 64<<20 {
			t.Errorf("blocked %v: %d bytes read, %d in the temp folder", blocked, sent, seen)
		}
	}
	srv.srvLimit.Reset("127.0.0.1")
	login(t, ts, c)
}

// restoreTest is a database with a backup code, on a server with WebAuthn.
type restoreTest struct {
	t    *testing.T
	ts   *httptest.Server
	srv  *Server
	c    *http.Client
	csrf string
	code string
}

func (x *restoreTest) form(path string, v url.Values) string {
	x.t.Helper()
	v.Set("csrf", x.csrf)
	r, err := x.c.PostForm(x.ts.URL+path, v)
	if err != nil {
		x.t.Fatal(err)
	}
	body(x.t, r)
	return loc(r)
}

func (x *restoreTest) page(path string) (string, string) {
	x.t.Helper()
	r, err := x.c.Get(x.ts.URL + path)
	if err != nil {
		x.t.Fatal(err)
	}
	return body(x.t, r), loc(r)
}

func (x *restoreTest) newCode() string {
	x.t.Helper()
	r, _ := x.c.PostForm(x.ts.URL+"/db/wa/methods/backup-code", url.Values{"csrf": {x.csrf}})
	m := codeRE.FindStringSubmatch(body(x.t, r))
	if m == nil {
		x.t.Fatal("no backup code shown")
	}
	return m[1]
}

func (x *restoreTest) enter(code string) string {
	x.t.Helper()
	return x.form("/db/wa/login", url.Values{"method": {"backup_code"}, "code": {code}})
}

func newRestoreTest(t *testing.T) *restoreTest {
	ts, srv := newWebAuthnServer(t)
	approving := approveAll(ts)
	x := &restoreTest{t: t, ts: ts, srv: srv, c: browser(ts)}
	x.csrf = login(t, ts, x.c)
	x.form("/", url.Values{"name": {"wa"}, "password": {"password1"}, "password2": {"password1"}})
	x.form("/db/wa/login", url.Values{"password": {"password1"}})
	x.form("/db/wa/methods/password", url.Values{"label": {"Office"}, "password": {"password2"}, "password2": {"password2"}})
	x.code = x.newCode()
	x.form("/db/wa/logout", url.Values{})
	approving.Store(false)
	return x
}

// TestRestoreWithPassword: a login with the backup code leads to a new
// password, which removes the other methods and the code; until then
// nothing changes.
func TestRestoreWithPassword(t *testing.T) {
	x := newRestoreTest(t)
	other := browser(x.ts) // has the database open meanwhile
	ocsrf := login(t, x.ts, other)
	r, _ := other.PostForm(x.ts.URL+"/db/wa/login", url.Values{"csrf": {ocsrf}, "password": {"password1"}})
	body(t, r)

	for range 2 { // leaving keeps everything
		if l := x.enter(x.code); l != "/db/wa/restore" {
			t.Fatalf("backup code: %s", l)
		}
		x.form("/db/wa/logout", url.Values{})
	}
	x.enter(x.code)
	p, _ := x.page("/db/wa/restore")
	for _, want := range []string{"data-restore-removed", "Office", `action="/db/wa/restore"`, `value="passkey"`, `value="security_key"`, `action="/db/wa/logout"`} {
		if !strings.Contains(p, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	for _, not := range []string{`href="/db/wa/certs"`, `id="reauth"`, "data-restore-kept", "server-passkey", `data-db="wa" data-csrf="" `} {
		if strings.Contains(p, not) {
			t.Errorf("the page has %s", not)
		}
	}
	for e, v := range map[string]url.Values{
		"mismatch": {"label": {"New"}, "password": {"password3"}, "password2": {"password4"}},
		"short":    {"label": {"New"}, "password": {"short"}, "password2": {"short"}},
		"label":    {"label": {" "}, "password": {"password3"}, "password2": {"password3"}},
	} {
		if l := x.form("/db/wa/restore", v); l != "/db/wa/restore?error="+e {
			t.Fatalf("%s: %s", e, l)
		}
	}
	if _, l := x.page("/db/wa/certs"); l != "/db/wa/restore" {
		t.Fatalf("not held after a failure: %s", l)
	}

	good := url.Values{"label": {"New"}, "password": {"password3"}, "password2": {"password3"}}
	if l := x.form("/db/wa/restore", good); l != "/db/wa/restore/done" {
		t.Fatalf("restore: %s", l)
	}
	if l := x.form("/db/wa/restore", good); l != "/db/wa/restore/done" { // sent twice
		t.Fatalf("restore again: %s", l)
	}
	p, _ = x.page("/db/wa/restore/done")
	m := codeRE.FindStringSubmatch(p)
	if m == nil || m[1] == x.code || !strings.Contains(p, "data-restored-removed") || !strings.Contains(p, "Office") {
		t.Fatal("the new backup code is not shown")
	}
	if _, l := x.page("/db/wa/restore/done"); l != "/db/wa/methods" {
		t.Fatalf("the code is shown twice: %s", l)
	}
	// An ordinary session: the pages are there, a change needs an approval.
	if p, _ := x.page("/db/wa/methods"); len(methodIDRE.FindAllString(p, -1)) != 2 || strings.Contains(p, "Office") {
		t.Fatal("methods after the restore")
	}
	if l := x.form("/db/wa/methods/password", good); !strings.Contains(l, "reauth=1") {
		t.Fatalf("a second password without authentication: %s", l)
	}
	if r, _ := other.Get(x.ts.URL + "/db/wa/certs"); !strings.HasPrefix(loc(r), "/?db=wa") {
		t.Fatalf("still open in the other browser: %s", loc(r))
	}
	x.form("/db/wa/logout", url.Values{})
	for _, pw := range []string{"password1", "password2"} {
		if l := x.form("/db/wa/login", url.Values{"password": {pw}}); !strings.Contains(l, "dblogin.error.password") {
			t.Fatalf("%s still opens: %s", pw, l)
		}
	}
	if l := x.enter(x.code); !strings.Contains(l, "dblogin.error.code") {
		t.Fatalf("the used code works again: %s", l)
	}
	if l := x.form("/db/wa/login", url.Values{"password": {"password3"}}); l != "/db/wa/" {
		t.Fatalf("the new password: %s", l)
	}
	x.form("/db/wa/logout", url.Values{})
	if l := x.enter(m[1]); l != "/db/wa/restore" {
		t.Fatalf("the new code: %s", l)
	}
	// Whoever still knows a password opens the database as usual instead.
	if l := x.form("/db/wa/login", url.Values{"password": {"password3"}}); l != "/db/wa/" {
		t.Fatalf("password over the restore: %s", l)
	}
	if _, l := x.page("/db/wa/certs"); l != "" {
		t.Fatalf("held after a login with the password: %s", l)
	}
}

// TestRestoreWithKey: the same with a passkey (whose PRF needs a second
// touch) and a security key, after which the database has no password.
func TestRestoreWithKey(t *testing.T) {
	for typ, lazy := range map[string]bool{"passkey": true, "security_key": false} {
		t.Run(typ, func(t *testing.T) {
			x := newRestoreTest(t)
			x.enter(x.code)
			k := newSoftKey(typ == "passkey", lazy)
			begin := func(typ string) (int, []byte) {
				st, _, raw := postJSON(t, x.c, x.ts.URL+"/db/wa/webauthn/register/begin", x.csrf, "application/x-www-form-urlencoded",
					[]byte(url.Values{"type": {typ}, "label": {"Key"}}.Encode()))
				return st, raw
			}
			if st, _ := begin("server_passkey"); st != http.StatusBadRequest {
				t.Fatalf("server passkey: %d", st)
			}
			// Begun here, it cannot be finished in an ordinary session.
			_, raw := begin(typ)
			x.form("/db/wa/login", url.Values{"password": {"password1"}})
			if st, _, _ := postJSON(t, x.c, x.ts.URL+"/db/wa/webauthn/register/finish", x.csrf, "application/json", k.create(t, raw)); st != http.StatusBadRequest {
				t.Fatalf("a key added without an approval: %d", st)
			}
			if st, _ := begin(typ); st != http.StatusForbidden {
				t.Fatalf("begun without an approval: %d", st)
			}
			x.form("/db/wa/logout", url.Values{})
			x.enter(x.code)
			st, raw := begin(typ)
			if st != http.StatusOK {
				t.Fatalf("begin: %d %s", st, raw)
			}
			st, out, raw := postJSON(t, x.c, x.ts.URL+"/db/wa/webauthn/register/finish", x.csrf, "application/json", k.create(t, raw))
			if a := out["assert"]; st == http.StatusOK && a != nil {
				if _, l := x.page("/db/wa/certs"); l != "/db/wa/restore" {
					t.Fatalf("free before the second touch: %s", l)
				}
				b, _ := json.Marshal(a)
				st, out, raw = postJSON(t, x.c, x.ts.URL+"/db/wa/webauthn/register/prf", x.csrf, "application/json", k.get(t, b))
			}
			if st != http.StatusOK || out["redirect"] != "/db/wa/restore/done" {
				t.Fatalf("restore: %d %s", st, raw)
			}
			p, _ := x.page("/db/wa/restore/done")
			if codeRE.FindStringSubmatch(p) == nil {
				t.Fatal("no new code")
			}
			p, _ = x.page("/db/wa/methods")
			ids := methodIDRE.FindAllStringSubmatch(p, -1)
			if len(ids) != 2 || !strings.Contains(p, "disabled") {
				t.Fatalf("methods: %v", ids)
			}
			// Without a password nothing asks for one.
			for _, not := range []string{`id="reauth-pw"`, `id="session-dbpw"`, `id="rekey-pw"`} {
				if strings.Contains(p, not) {
					t.Errorf("a password is asked for: %s", not)
				}
			}
			x.form("/db/wa/logout", url.Values{})
			if p, _ = x.page("/"); strings.Contains(p, `id="pw-wa"`) || !strings.Contains(p, `data-webauthn="login" data-db="wa"`) {
				t.Fatal("the login of a database without a password")
			}
			st, _, raw = postJSON(t, x.c, x.ts.URL+"/db/wa/webauthn/login/begin", x.csrf, "", nil)
			if st != http.StatusOK {
				t.Fatalf("login: %d %s", st, raw)
			}
			if st, out, _ := postJSON(t, x.c, x.ts.URL+"/db/wa/webauthn/login/finish", x.csrf, "application/json", k.get(t, raw)); st != http.StatusOK || out["redirect"] != "/db/wa/" {
				t.Fatalf("login: %d %v", st, out)
			}
		})
	}
}

// TestRestoreHolds tries every route of a database in a session opened with
// the backup code: all but those of the restore lead back to it.
func TestRestoreHolds(t *testing.T) {
	x := newRestoreTest(t)
	x.enter(x.code)
	allowed := map[string]bool{
		"POST /db/{name}/login": true, "POST /db/{name}/logout": true, "GET /db/{name}/converting": true,
		"GET /db/{name}/restore": true, "POST /db/{name}/restore": true,
		"POST /db/{name}/webauthn/login/begin": true, "POST /db/{name}/webauthn/login/finish": true,
		"POST /db/{name}/webauthn/register/begin": true, "POST /db/{name}/webauthn/register/finish": true, "POST /db/{name}/webauthn/register/prf": true,
	}
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	var routes []string
	for _, m := range regexp.MustCompile(`HandleFunc\("((?:GET|POST) /db/[^"]*)"`).FindAllStringSubmatch(string(src), -1) {
		routes = append(routes, m[1])
	}
	for _, m := range regexp.MustCompile(`HandleFunc\("(GET |POST )"\+base\+"([^"]*)"`).FindAllStringSubmatch(string(src), -1) {
		routes = append(routes, m[1]+"/db/{name}"+m[2])
	}
	routes = append(routes, "GET /db/{name}/connectors/{id}/accounts")
	if len(routes) < 100 {
		t.Fatalf("only %d routes found", len(routes))
	}
	param := regexp.MustCompile(`\{[^}]*\}`)
	for _, rt := range routes {
		if allowed[rt] {
			continue
		}
		if strings.HasSuffix(rt, "/connectors/new/") { // one per type
			rt += "est"
		}
		method, path, _ := strings.Cut(rt, " ")
		path = param.ReplaceAllString(strings.ReplaceAll(strings.ReplaceAll(path, "{name}", "wa"), "{$}", ""), "1")
		req, _ := http.NewRequest(method, x.ts.URL+path, strings.NewReader(url.Values{"csrf": {x.csrf}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r, err := x.c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body(t, r)
		if r.StatusCode != http.StatusSeeOther || loc(r) != "/db/wa/restore" {
			t.Errorf("%s: %d %s", rt, r.StatusCode, loc(r))
		}
	}
	// Scripts and htmx are told so.
	if st, out, _ := postJSON(t, x.c, x.ts.URL+"/db/wa/webauthn/confirm/begin", x.csrf, "", nil); st != http.StatusForbidden || out["error"] == nil {
		t.Errorf("script: %d %v", st, out)
	}
	req, _ := http.NewRequest("GET", x.ts.URL+"/db/wa/certs", nil)
	req.Header.Set("HX-Request", "true")
	if r, _ := x.c.Do(req); r.Header.Get("HX-Redirect") != "/db/wa/restore" {
		t.Errorf("htmx: %d", r.StatusCode)
	}
}

// TestRestoreCodeGone: a code replaced elsewhere ends the session it opened.
func TestRestoreCodeGone(t *testing.T) {
	x := newRestoreTest(t)
	x.enter(x.code)
	other := &restoreTest{t: t, ts: x.ts, c: browser(x.ts)}
	other.csrf = login(t, x.ts, other.c)
	other.form("/db/wa/login", url.Values{"password": {"password1"}})
	srv := x.srv
	sess := func() (ds *session.Session) {
		srv.dbs.EndWhere("", func(s *session.Session) bool {
			if !s.Restoring() {
				ds = s
			}
			return false
		})
		return ds
	}()
	other.form("/db/wa/methods/backup-code", url.Values{"approval": {sess.Approve(actBackupCode)}})
	if _, l := x.page("/db/wa/restore"); !strings.HasPrefix(l, "/?db=wa") {
		t.Fatalf("the session goes on: %s", l)
	}
}
