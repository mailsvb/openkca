package web

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/mailsvb/openkca/internal/audit"
	"github.com/mailsvb/openkca/internal/dbsc"
)

// device plays a browser with Device Bound Session Credentials.
type device struct {
	key *ecdsa.PrivateKey
	id  string
}

func newDevice(t *testing.T) *device {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &device{key: k}
}

func (d *device) proof(t *testing.T, challenge string, register bool) string {
	t.Helper()
	jwk := ""
	if register {
		b, _ := d.key.PublicKey.Bytes()
		jwk = fmt.Sprintf(`,"jwk":{"kty":"EC","crv":"P-256","x":%q,"y":%q}`, b64u(b[1:33]), b64u(b[33:]))
	}
	signed := b64u([]byte(`{"alg":"ES256","typ":"dbsc+jwt"`+jwk+`}`)) + "." + b64u(fmt.Appendf(nil, `{"jti":%q}`, challenge))
	sum := sha256.Sum256([]byte(signed))
	r, s, err := ecdsa.Sign(rand.Reader, d.key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return signed + "." + b64u(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...))
}

// send posts to one of the endpoints with the headers h.
func (d *device) send(t *testing.T, c *http.Client, u string, h map[string]string) (*http.Response, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest("POST", u, nil)
	for k, v := range h {
		req.Header.Set(k, v)
	}
	r, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	json.Unmarshal([]byte(body(t, r)), &out)
	return r, out
}

var (
	registrationRE = regexp.MustCompile(`^\(ES256 RS256\);path="/session/bind";challenge="([A-Z2-7]+)"$`)
	challengeRE    = regexp.MustCompile(`^"([A-Z2-7]+)";id="([A-Z2-7]+)"$`)
)

// signIn signs in and returns the challenge the answer offers.
func signIn(t *testing.T, ts *httptest.Server, c *http.Client) string {
	t.Helper()
	r, err := c.PostForm(ts.URL+"/login", url.Values{"username": {"admin"}, "password": {serverPassword}})
	if err != nil || r.StatusCode != http.StatusSeeOther {
		t.Fatalf("login: %v %v", r, err)
	}
	if m := registrationRE.FindStringSubmatch(r.Header.Get("Secure-Session-Registration")); m != nil {
		return m[1]
	}
	return ""
}

func (d *device) bind(t *testing.T, ts *httptest.Server, c *http.Client, quote string) *http.Response {
	t.Helper()
	ch := signIn(t, ts, c)
	if ch == "" {
		t.Fatal("the login offers no binding")
	}
	r, out := d.send(t, c, ts.URL+bindPath, map[string]string{"Secure-Session-Response": quote + d.proof(t, ch, true) + quote})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("binding: %d", r.StatusCode)
	}
	d.id, _ = out["session_identifier"].(string)
	b, _ := json.Marshal(out)
	for _, want := range []string{`"refresh_url":"/session/refresh"`, `"include_site":false`, `"name":"__Host-okca-device"`, `"attributes":"Path=/; Secure; HttpOnly; SameSite=Strict"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("no %s in %s", want, b)
		}
	}
	return r
}

// stolen is another browser with a copy of c's cookies, those named only.
func stolen(t *testing.T, ts *httptest.Server, c *http.Client, names ...string) *http.Client {
	t.Helper()
	u, _ := url.Parse(ts.URL)
	n := browser(ts)
	n.Jar, _ = cookiejar.New(nil)
	var cs []*http.Cookie
	for _, k := range c.Jar.Cookies(u) {
		for _, name := range names {
			if k.Name == name {
				cs = append(cs, &http.Cookie{Name: k.Name, Value: k.Value, Path: "/", Secure: true})
			}
		}
	}
	if len(cs) != len(names) {
		t.Fatalf("cookies: %v", cs)
	}
	n.Jar.SetCookies(u, cs)
	return n
}

// TestDeviceBinding: once the browser bound its session, the session cookie
// alone opens nothing, and only the device renews the second one.
func TestDeviceBinding(t *testing.T) {
	events, err := audit.OpenServer(t.Context(), t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { events.Close() })
	ts, srv := newTestServer(t, func(c *Config) { c.Audit = events })
	c := browser(ts)
	d := newDevice(t)
	r := d.bind(t, ts, c, "") // Chrome sends no quotes
	ck := r.Header.Get("Set-Cookie")
	for _, want := range []string{"__Host-okca-device=", "Path=/", "Max-Age=600", "HttpOnly", "Secure", "SameSite=Strict"} {
		if !strings.Contains(ck, want) {
			t.Errorf("no %s in %s", want, ck)
		}
	}
	ss := srv.auth.ByDevice(d.id)
	if ss == nil || !signedIn(t, ts.URL, c) {
		t.Fatal("the bound browser is not signed in")
	}
	if p, _ := c.Get(ts.URL + "/profile"); !strings.Contains(body(t, p), "bound to device") {
		t.Error("the Sessions page does not show it")
	}

	// Another device, without the second cookie or with a wrong one.
	thief := stolen(t, ts, c, authCookie)
	if signedIn(t, ts.URL, thief) {
		t.Fatal("a stolen session cookie opens the session")
	}
	u, _ := url.Parse(ts.URL)
	thief.Jar.SetCookies(u, []*http.Cookie{{Name: deviceCookie, Value: "guess", Path: "/", Secure: true}})
	for range 3 {
		if signedIn(t, ts.URL, thief) {
			t.Fatal("a stolen session cookie opens the session")
		}
	}
	if st, out := getJSON(t, thief, ts.URL+"/session"); st != http.StatusOK || out["signed_in"] != false || out["csrf"] != nil {
		t.Errorf("GET /session: %d %v", st, out)
	}
	if r, _ := thief.PostForm(ts.URL+"/logout", url.Values{"csrf": {ss.CSRF}}); r.StatusCode != http.StatusUnauthorized {
		t.Errorf("a stolen cookie signs out: %d", r.StatusCode)
	}
	if !signedIn(t, ts.URL, c) {
		t.Error("the refused request ended the real session")
	}
	es, _ := srv.cfg.Audit.List(t.Context(), audit.Filter{Outcome: audit.Failure, Text: "device", Limit: 20})
	if len(es) != 1 || es[0].Action != "server.session_refused" {
		t.Errorf("audit log: %+v", es)
	}

	// Renewing: a challenge first, then the proof.
	refresh := func(c *http.Client, d *device, id, proof string) *http.Response {
		h := map[string]string{"Sec-Secure-Session-Id": `"` + id + `"`}
		if proof != "" {
			h["Secure-Session-Response"] = `"` + proof + `"`
		}
		r, _ := d.send(t, c, ts.URL+refreshPath, h)
		if l := r.Header.Get("Location"); l != "" {
			t.Errorf("the browser is sent to %s, and would wait for ever", l)
		}
		return r
	}
	challenge := func(r *http.Response) string {
		t.Helper()
		m := challengeRE.FindStringSubmatch(r.Header.Get("Secure-Session-Challenge"))
		if r.StatusCode != http.StatusForbidden || m == nil || m[2] != d.id {
			t.Fatalf("no challenge: %d %v", r.StatusCode, r.Header)
		}
		return m[1]
	}
	used := ss
	seen, _ := srv.auth.Left(used)
	ch := challenge(refresh(c, d, d.id, ""))
	p := d.proof(t, ch, false)
	if r := refresh(c, d, d.id, p); r.StatusCode != http.StatusOK || !strings.Contains(r.Header.Get("Set-Cookie"), deviceCookie) || r.Header.Get("Set-Cookie") == ck {
		t.Fatalf("renewing: %d %v", r.StatusCode, r.Header)
	}
	if left, _ := srv.auth.Left(used); left > seen {
		t.Error("renewing counts as using the session")
	}
	// A proof that comes twice, or late, gets a new challenge.
	challenge(refresh(c, d, d.id, p))
	if r := refresh(thief, newDevice(t), d.id, newDevice(t).proof(t, challenge(refresh(thief, d, d.id, "")), false)); r.StatusCode != http.StatusUnauthorized {
		t.Errorf("another device's proof: %d", r.StatusCode)
	}
	if !signedIn(t, ts.URL, c) {
		t.Error("another device's proof ended the session")
	}

	// Signed out: the browser is told that it is over.
	r, _ = c.PostForm(ts.URL+"/logout", url.Values{"csrf": {ss.CSRF}})
	if n := len(r.Header.Values("Set-Cookie")); n != 2 {
		t.Errorf("signing out removes %d cookies", n)
	}
	for _, id := range []string{d.id, "", "none"} {
		if r := refresh(c, d, id, ""); r.StatusCode != http.StatusUnauthorized {
			t.Errorf("renewing %q after signing out: %d", id, r.StatusCode)
		}
	}
}

// TestDeviceBindingRefused: only who got the login's answer can bind the
// session, and only once.
func TestDeviceBindingRefused(t *testing.T) {
	ts, srv := newTestServer(t)
	c := browser(ts)
	ch := signIn(t, ts, c)
	d := newDevice(t)
	post := func(c *http.Client, proof string) int {
		r, _ := d.send(t, c, ts.URL+bindPath, map[string]string{"Secure-Session-Response": `"` + proof + `"`})
		return r.StatusCode
	}
	if st := post(browser(ts), d.proof(t, ch, true)); st != http.StatusUnauthorized {
		t.Errorf("without the session: %d", st)
	}
	if st := post(stolen(t, ts, c, authCookie), newDevice(t).proof(t, "guess", true)); st != http.StatusBadRequest {
		t.Errorf("without the challenge: %d", st)
	}
	if st := post(c, d.proof(t, ch, true)); st != http.StatusOK {
		t.Errorf("the browser: %d", st)
	}
	if st := post(c, newDevice(t).proof(t, ch, true)); st != http.StatusBadRequest {
		t.Errorf("a second device: %d", st)
	}
	if n := len(srv.auth.List()); n != 1 || !srv.auth.List()[0].Bound {
		t.Errorf("%d sessions", n)
	}

	// Never bound, as in most browsers: nothing changes.
	o := browser(ts)
	signIn(t, ts, o)
	if !signedIn(t, ts.URL, o) {
		t.Error("a browser that does not bind is not signed in")
	}
	// Switched off.
	off, _ := newTestServer(t, func(c *Config) { c.NoDeviceBinding = true })
	c = browser(off)
	if ch := signIn(t, off, c); ch != "" {
		t.Error("offered although it is off")
	}
}

func TestSFString(t *testing.T) {
	for in, want := range map[string]string{`"abc"`: "abc", `abc.d-_f`: "abc.d-_f", ` "abc";x=1 `: "abc", `"abc`: "", `"a\"b"`: "", `a b`: "", `a, b`: "", "": ""} {
		if got := sfString(in); got != want {
			t.Errorf("%s = %q, want %q", in, got, want)
		}
	}
	if dbsc.CookieLife.Minutes() != 10 {
		t.Error("the documentation says 10 minutes")
	}
}
