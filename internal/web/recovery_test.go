package web

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

// TestBackupCodeRecovery: a session opened with the backup code can add a
// way in without a time limit, and the code works until it did.
func TestBackupCodeRecovery(t *testing.T) {
	ts, _ := newWebAuthnServer(t)
	c := browser(ts)
	csrf := login(t, ts, c)
	form := func(path string, v url.Values) string {
		t.Helper()
		v.Set("csrf", csrf)
		r, err := c.PostForm(ts.URL+path, v)
		if err != nil {
			t.Fatal(err)
		}
		body(t, r)
		return loc(r)
	}
	form("/", url.Values{"name": {"wa"}, "password": {"password1"}, "password2": {"password1"}})
	newCode := func() string {
		t.Helper()
		r, _ := c.PostForm(ts.URL+"/db/wa/methods/backup-code", url.Values{"csrf": {csrf}})
		m := codeRE.FindStringSubmatch(body(t, r))
		if m == nil {
			t.Fatal("no backup code shown")
		}
		return m[1]
	}
	form("/db/wa/login", url.Values{"password": {"password1"}})
	code := newCode()
	form("/db/wa/logout", url.Values{})

	// The window after a login is over at once from here on.
	session.ConfirmFor = 0
	t.Cleanup(func() { session.ConfirmFor = 2 * time.Minute })
	enter := func(code string) string {
		return form("/db/wa/login", url.Values{"method": {"backup_code"}, "code": {code}})
	}
	for range 2 { // leaving without a new method keeps the code
		if l := enter(code); !strings.Contains(l, "notice=codeused") {
			t.Fatalf("backup code: %s", l)
		}
		form("/db/wa/logout", url.Values{})
	}
	enter(code)
	r, _ := c.Get(ts.URL + "/db/wa/methods")
	page := body(t, r)
	if !strings.Contains(page, `data-alert="recovery"`) || !strings.Contains(page, `action="/db/wa/methods/password">`) {
		t.Fatal("the methods page does not ask for a new method")
	}
	// Only adding is free: everything else needs an authentication.
	id := methodIDRE.FindStringSubmatch(page)[1]
	for _, path := range []string{"/methods/" + id + "/remove", "/methods/" + id + "/rename", "/methods/rekey", "/methods/background"} {
		if l := form("/db/wa"+path, url.Values{"label": {"x"}, "password": {"password1"}}); !strings.Contains(l, "reauth=1") {
			t.Fatalf("%s without authentication: %s", path, l)
		}
	}
	if l := form("/db/wa/methods/password", url.Values{"label": {"New"}, "password": {"password2"}, "password2": {"password2"}}); !strings.Contains(l, "notice=added") {
		t.Fatalf("adding a password: %s", l)
	}
	// The recovery is over, and so is the code.
	if l := form("/db/wa/methods/password", url.Values{"label": {"Third"}, "password": {"password3"}, "password2": {"password3"}}); !strings.Contains(l, "reauth=1") {
		t.Fatalf("a second password without authentication: %s", l)
	}
	r, _ = c.Get(ts.URL + "/db/wa/methods")
	if strings.Contains(body(t, r), `data-alert="recovery"`) {
		t.Fatal("the alert stays")
	}
	form("/db/wa/logout", url.Values{})
	if l := enter(code); !strings.Contains(l, "dblogin.error.code") {
		t.Fatalf("the used code works again: %s", l)
	}
	if l := form("/db/wa/login", url.Values{"password": {"password2"}}); l != "/db/wa/" {
		t.Fatalf("the new password: %s", l)
	}

	// Setting a new password in place of a forgotten one, a security key
	// and a new code end it too.
	for name, add := range map[string]func(){
		"password change": func() {
			form("/db/wa/methods/"+id+"/password", url.Values{"password": {"password4"}, "password2": {"password4"}})
		},
		"key": func() {
			k := newSoftKey(false, false)
			_, _, raw := postJSON(t, c, ts.URL+"/db/wa/webauthn/register/begin", csrf, "application/x-www-form-urlencoded",
				[]byte(url.Values{"type": {"security_key"}, "label": {"Key"}}.Encode()))
			if st, _, raw := postJSON(t, c, ts.URL+"/db/wa/webauthn/register/finish", csrf, "application/json", k.create(t, raw)); st != http.StatusOK {
				t.Fatalf("security key: %d %s", st, raw)
			}
		},
		"new code": func() { newCode() },
	} {
		session.ConfirmFor = 2 * time.Minute
		form("/db/wa/login", url.Values{"password": {"password2"}})
		code := newCode()
		form("/db/wa/logout", url.Values{})
		session.ConfirmFor = 0
		enter(code)
		add()
		form("/db/wa/logout", url.Values{})
		if l := enter(code); !strings.Contains(l, "dblogin.error.code") {
			t.Fatalf("%s: the used code still works: %s", name, l)
		}
	}
}
