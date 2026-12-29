package web

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"

	"github.com/mailsvb/openkca/internal/session"
)

const (
	testRPID   = "ca.example.org"
	testOrigin = "https://ca.example.org"
)

// softKey is a software WebAuthn authenticator with the PRF extension:
// ES256 (or ML-DSA-44) signatures, attestation "none", PRF = HMAC-SHA256
// over the salt.
type softKey struct {
	priv       *ecdsa.PrivateKey
	pq         *mldsa.PrivateKey // signs with ML-DSA-44 instead of ES256
	id         []byte
	secret     []byte
	count      uint32
	flags      byte   // backup flags: 0 for a security key, BE|BS for a passkey
	userHandle []byte // set for a passkey (discoverable)
	lazyPRF    bool   // evaluates the PRF only on assertions
	noPRF      bool   // has no PRF at all
	quiet      bool   // creates without user presence and verification (conditional create)
}

// newMLDSAKey is a passkey with an ML-DSA-44 key.
func newMLDSAKey(t *testing.T, lazy bool) *softKey {
	t.Helper()
	k := newSoftKey(true, lazy)
	var err error
	if k.pq, err = mldsa.GenerateKey(mldsa.MLDSA44()); err != nil {
		t.Fatal(err)
	}
	return k
}

// sign signs authenticator data and client data as an assertion does.
func (k *softKey) sign(t *testing.T, ad, cd []byte) []byte {
	t.Helper()
	h := sha256.Sum256(cd)
	msg := append(append([]byte(nil), ad...), h[:]...)
	var sig []byte
	var err error
	if k.pq != nil {
		sig, err = k.pq.Sign(nil, msg, &mldsa.Options{})
	} else {
		digest := sha256.Sum256(msg)
		sig, err = ecdsa.SignASN1(rand.Reader, k.priv, digest[:])
	}
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// coseKey is the credential public key in COSE form.
func (k *softKey) coseKey(t *testing.T) []byte {
	t.Helper()
	m := map[int]any{1: 2, 3: -7, -1: 1,
		-2: k.priv.PublicKey.X.FillBytes(make([]byte, 32)), -3: k.priv.PublicKey.Y.FillBytes(make([]byte, 32))}
	if k.pq != nil {
		m = map[int]any{1: 7, 3: -48, -1: k.pq.PublicKey().Bytes()} // AKP, ML-DSA-44
	}
	b, err := webauthncbor.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func newSoftKey(passkey, lazy bool) *softKey {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k := &softKey{priv: priv, id: make([]byte, 16), secret: make([]byte, 32), lazyPRF: lazy}
	rand.Read(k.id)
	rand.Read(k.secret)
	if passkey {
		k.flags = 0x18
	}
	return k
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (k *softKey) prf(salt []byte) string {
	m := hmac.New(sha256.New, k.secret)
	m.Write(salt)
	return b64u(m.Sum(nil))
}

func (k *softKey) authData(attested []byte) []byte {
	rp := sha256.Sum256([]byte(testRPID))
	flags := byte(0x01|0x04) | k.flags // UP, UV
	if attested != nil {
		flags |= 0x40
		if k.quiet {
			flags &^= 0x01 | 0x04
		}
	}
	k.count++
	out := append(rp[:], flags)
	out = binary.BigEndian.AppendUint32(out, k.count)
	return append(out, attested...)
}

func clientData(typ string, challenge protocol.URLEncodedBase64) []byte {
	b, _ := json.Marshal(map[string]string{"type": typ, "challenge": b64u(challenge), "origin": testOrigin})
	return b
}

// create answers a registration.
func (k *softKey) create(t *testing.T, raw []byte) []byte {
	t.Helper()
	var opts protocol.CredentialCreation
	if err := json.Unmarshal(raw, &opts); err != nil {
		t.Fatalf("creation options %s: %v", raw, err)
	}
	if opts.Response.RelyingParty.ID != testRPID {
		t.Fatalf("rp id %q", opts.Response.RelyingParty.ID)
	}
	if k.flags != 0 {
		id, _ := opts.Response.User.ID.(string)
		k.userHandle, _ = base64.RawURLEncoding.DecodeString(id)
		if len(k.userHandle) != 16 {
			t.Fatalf("user handle %q", id)
		}
	}
	alg := webauthncose.AlgES256
	if k.pq != nil {
		alg = webauthncose.AlgMLDSA44
	}
	offered := false
	for _, p := range opts.Response.Parameters {
		offered = offered || p.Algorithm == alg
	}
	if !offered {
		t.Fatalf("algorithm %d not offered: %v", alg, opts.Response.Parameters)
	}
	attested := append(make([]byte, 16), byte(len(k.id)>>8), byte(len(k.id)))
	attested = append(append(attested, k.id...), k.coseKey(t)...)
	att, err := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": k.authData(attested)})
	if err != nil {
		t.Fatal(err)
	}
	ext := map[string]any{"enabled": !k.noPRF}
	if p := opts.Response.Extensions.PRF; p != nil && len(p.Eval.First) > 0 && !k.lazyPRF && !k.noPRF {
		ext["results"] = map[string]string{"first": k.prf(p.Eval.First)}
	}
	exts := map[string]any{}
	if opts.Response.Extensions.PRF != nil { // only what was asked for
		exts["prf"] = ext
	}
	out, _ := json.Marshal(map[string]any{
		"id": b64u(k.id), "rawId": b64u(k.id), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b64u(clientData("webauthn.create", opts.Response.Challenge)),
			"attestationObject": b64u(att), "transports": []string{"usb"}},
		"clientExtensionResults": exts,
	})
	return out
}

// get answers an assertion; it fails the test when the key is not allowed.
func (k *softKey) get(t *testing.T, raw []byte) []byte {
	t.Helper()
	var opts protocol.CredentialAssertion
	if err := json.Unmarshal(raw, &opts); err != nil {
		t.Fatalf("assertion options %s: %v", raw, err)
	}
	// A discoverable login (no allowed credentials) takes any passkey.
	allowed := len(opts.Response.AllowedCredentials) == 0 && k.userHandle != nil
	for _, c := range opts.Response.AllowedCredentials {
		allowed = allowed || bytes.Equal(c.CredentialID, k.id)
	}
	if !allowed {
		t.Fatal("the key is not among the allowed credentials")
	}
	cd := clientData("webauthn.get", opts.Response.Challenge)
	ad := k.authData(nil)
	resp := map[string]any{"clientDataJSON": b64u(cd), "authenticatorData": b64u(ad), "signature": b64u(k.sign(t, ad, cd))}
	if k.userHandle != nil {
		resp["userHandle"] = b64u(k.userHandle)
	}
	ext := map[string]any{}
	if p := opts.Response.Extensions.PRF; p != nil && !k.noPRF {
		// A salt for this credential, else the one for every credential.
		if v, ok := p.EvalByCredential[b64u(k.id)]; ok {
			ext["prf"] = map[string]any{"results": map[string]string{"first": k.prf(v.First)}}
		} else if len(p.Eval.First) > 0 {
			ext["prf"] = map[string]any{"results": map[string]string{"first": k.prf(p.Eval.First)}}
		}
	}
	out, _ := json.Marshal(map[string]any{"id": b64u(k.id), "rawId": b64u(k.id), "type": "public-key",
		"response": resp, "clientExtensionResults": ext})
	return out
}

func newWebAuthnServer(t *testing.T) (*httptest.Server, *Server) {
	return newTestServer(t, func(c *Config) {
		c.WebAuthn = WebAuthnConfig{RPID: testRPID, Origins: []string{testOrigin}}
	})
}

// postJSON posts a body (form or JSON) with the CSRF header and decodes the
// JSON answer.
func postJSON(t *testing.T, c *http.Client, u, csrf, ctype string, payload []byte) (int, map[string]any, []byte) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, u, bytes.NewReader(payload))
	req.Header.Set("X-CSRF-Token", csrf)
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	r, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	raw, _ := io.ReadAll(r.Body)
	var out map[string]any
	json.Unmarshal(raw, &out)
	return r.StatusCode, out, raw
}

var codeRE = regexp.MustCompile(`id="backup-code" class="backupcode">([0-9A-Z-]+)<`)

func TestWebAuthnAndBackupCode(t *testing.T) {
	ts, _ := newWebAuthnServer(t)
	approving := approveAll(ts)
	c := client(t, ts)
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
	form("/", url.Values{"name": {"wa"}, "password": {"password1"}, "password2": {"password1"}})
	if loc := form("/db/wa/login", url.Values{"password": {"password1"}}).Header.Get("Location"); loc != "/db/wa/" {
		t.Fatalf("login: %s", loc)
	}
	r, _ := c.Get(ts.URL + "/db/wa/certs")
	if !strings.Contains(body(t, r), "/db/wa/methods") {
		t.Fatal("no notice about the missing backup code")
	}

	register := func(k *softKey, typ, label string) {
		t.Helper()
		st, _, raw := postJSON(t, c, ts.URL+"/db/wa/webauthn/register/begin", csrf, "application/x-www-form-urlencoded",
			[]byte(url.Values{"type": {typ}, "label": {label}}.Encode()))
		if st != http.StatusOK {
			t.Fatalf("register begin: %d %s", st, raw)
		}
		st, out, raw := postJSON(t, c, ts.URL+"/db/wa/webauthn/register/finish", csrf, "application/json", k.create(t, raw))
		if st != http.StatusOK {
			t.Fatalf("register finish: %d %s", st, raw)
		}
		if a, ok := out["assert"]; ok {
			if !k.lazyPRF {
				t.Fatal("second touch for a key that evaluated the PRF")
			}
			opts, _ := json.Marshal(a)
			st, out, raw = postJSON(t, c, ts.URL+"/db/wa/webauthn/register/prf", csrf, "application/json", k.get(t, opts))
			if st != http.StatusOK {
				t.Fatalf("register prf: %d %s", st, raw)
			}
		} else if k.lazyPRF {
			t.Fatal("no second touch for a key without PRF output")
		}
		if !strings.Contains(out["redirect"].(string), "notice=added") {
			t.Fatalf("register: %v", out)
		}
	}
	// No key yet: no Signal API data, and viewing the page makes no user
	// handle.
	r, _ = c.Get(ts.URL + "/db/wa/methods")
	if pageSignal(t, body(t, r)) != nil {
		t.Fatal("signal data without a key")
	}
	yubi := newSoftKey(false, false)
	register(yubi, "security_key", "Desk key")
	phone := newSoftKey(true, true)
	register(phone, "passkey", "Phone")
	pq := newMLDSAKey(t, false) // post-quantum, PRF at creation
	register(pq, "passkey", "PQ phone")
	// A key without PRF support is refused.
	old := newSoftKey(false, false)
	old.noPRF = true
	_, _, raw := postJSON(t, c, ts.URL+"/db/wa/webauthn/register/begin", csrf, "application/x-www-form-urlencoded",
		[]byte(url.Values{"type": {"security_key"}, "label": {"Old key"}}.Encode()))
	if st, out, _ := postJSON(t, c, ts.URL+"/db/wa/webauthn/register/finish", csrf, "application/json", old.create(t, raw)); st != http.StatusUnprocessableEntity ||
		!strings.Contains(out["error"].(string), "PRF") {
		t.Fatalf("key without PRF: %d %v", st, out)
	}
	r, _ = c.Get(ts.URL + "/db/wa/methods")
	page := body(t, r)
	if !strings.Contains(page, "Desk key") || !strings.Contains(page, "Phone") || !strings.Contains(page, "Passkey") || strings.Contains(page, "Old key") {
		t.Fatal("keys not listed")
	}
	if ids := acceptedIDs(t, pageSignal(t, page)); !slices.Equal(ids, sortedIDs(yubi, phone, pq)) {
		t.Fatalf("signal on the methods page: %v", ids)
	}

	logout := func() {
		t.Helper()
		form("/db/wa/logout", url.Values{})
	}
	keyLogin := func(k *softKey) (int, map[string]any) {
		t.Helper()
		st, _, raw := postJSON(t, c, ts.URL+"/db/wa/webauthn/login/begin", csrf, "", nil)
		if st != http.StatusOK {
			t.Fatalf("login begin: %d %s", st, raw)
		}
		st, out, _ := postJSON(t, c, ts.URL+"/db/wa/webauthn/login/finish", csrf, "application/json", k.get(t, raw))
		return st, out
	}
	for _, k := range []*softKey{yubi, phone, pq} {
		logout()
		if st, out := keyLogin(k); st != http.StatusOK || out["redirect"] != "/db/wa/" {
			t.Fatalf("login with a key: %d %v", st, out)
		}
		if r, _ := c.Get(ts.URL + "/db/wa/certs"); r.StatusCode != http.StatusOK {
			t.Fatalf("after key login: %d", r.StatusCode)
		}
	}
	// A key whose PRF output differs does not open the database.
	logout()
	evil := *yubi
	evil.secret = bytes.Repeat([]byte{1}, 32)
	if st, out := keyLogin(&evil); st != http.StatusUnauthorized || out["error"] == nil {
		t.Fatalf("wrong PRF output: %d %v", st, out)
	}
	// A finish without a begin is refused.
	if st, _, _ := postJSON(t, c, ts.URL+"/db/wa/webauthn/login/finish", csrf, "application/json", []byte("{}")); st != http.StatusBadRequest {
		t.Fatalf("finish without begin: %d", st)
	}

	// The login page offers keys and passkeys for this database.
	r, _ = c.Get(ts.URL + "/")
	if !strings.Contains(body(t, r), `data-webauthn="login" data-db="wa"`) {
		t.Fatal("no key login on the database list")
	}

	// Backup code: shown once, works until there is another way in.
	if st, out := keyLogin(yubi); st != http.StatusOK {
		t.Fatalf("login: %d %v", st, out)
	}
	r, _ = c.PostForm(ts.URL+"/db/wa/methods/backup-code", url.Values{"csrf": {csrf}})
	m := codeRE.FindStringSubmatch(body(t, r))
	if m == nil {
		t.Fatal("no backup code shown")
	}
	r, _ = c.Get(ts.URL + "/db/wa/certs")
	if strings.Contains(body(t, r), `data-alert="nobackup"`) {
		t.Fatal("the notice stays with a backup code")
	}
	logout()
	if loc := form("/db/wa/login", url.Values{"method": {"backup_code"}, "code": {"AAAAA-AAAAA-AAAAA-AAAAA-AAAAAA"}}).Header.Get("Location"); !strings.Contains(loc, "dblogin.error.code") {
		t.Fatalf("wrong code: %s", loc)
	}
	if loc := form("/db/wa/login", url.Values{"method": {"backup_code"}, "code": {strings.ToLower(m[1])}}).Header.Get("Location"); !strings.Contains(loc, "notice=codeused") {
		t.Fatalf("backup code: %s", loc)
	}
	if loc := form("/db/wa/auth", url.Values{"password": {"password1"}}).Header.Get("Location"); strings.Contains(loc, "error") {
		t.Fatalf("confirming with the password: %s", loc)
	}
	logout()
	if loc := form("/db/wa/login", url.Values{"method": {"backup_code"}, "code": {m[1]}}).Header.Get("Location"); !strings.Contains(loc, "dblogin.error.code") {
		t.Fatalf("code used twice: %s", loc)
	}

	// Without an approval nothing changes; a password or a key gives it.
	approving.Store(false)
	session.ConfirmFor = 0
	t.Cleanup(func() { session.ConfirmFor = 2 * time.Minute })
	form("/db/wa/login", url.Values{"password": {"password1"}})
	if loc := form("/db/wa/methods/password", url.Values{"label": {"x"}, "password": {"password2"}, "password2": {"password2"}}).Header.Get("Location"); !strings.Contains(loc, "reauth=1") {
		t.Fatalf("change without confirmation: %s", loc)
	}
	r, _ = c.Get(ts.URL + "/db/wa/methods?reauth=1")
	if p := body(t, r); !strings.Contains(p, `id="reauth" aria-labelledby="reauth-h" open data-autoopen`) || !strings.Contains(p, `action="/db/wa/auth"`) ||
		!strings.Contains(p, "data-reauth-key") {
		t.Fatal("methods page without confirmation")
	}
	if r, _ := c.Get(ts.URL + "/db/wa/auth"); !strings.Contains(body(t, r), `"confirmed":false`) {
		t.Fatal("auth status while unconfirmed")
	}
	session.ConfirmFor = 2 * time.Minute
	if st, out, _ := postJSON(t, c, ts.URL+"/db/wa/auth", csrf, "application/x-www-form-urlencoded", []byte("password=wrong+password")); st != http.StatusUnauthorized || out["error"] == nil {
		t.Fatalf("confirm with a wrong password (JS): %d %v", st, out)
	}
	if loc := form("/db/wa/methods/confirm", url.Values{"password": {"wrong password"}}).Header.Get("Location"); !strings.Contains(loc, "error=confirm_password") {
		t.Fatalf("confirm with a wrong password: %s", loc)
	}
	st, _, raw := postJSON(t, c, ts.URL+"/db/wa/webauthn/confirm/begin", csrf, "application/x-www-form-urlencoded", []byte("approve=methods/password"))
	if st != http.StatusOK {
		t.Fatalf("confirm begin: %d %s", st, raw)
	}
	st, out, _ := postJSON(t, c, ts.URL+"/db/wa/webauthn/confirm/finish", csrf, "application/json", phone.get(t, raw))
	if st != http.StatusOK || !strings.Contains(out["redirect"].(string), "/methods") {
		t.Fatalf("confirm with a passkey: %d %v", st, out)
	}
	if loc := form("/db/wa/methods/password", url.Values{"label": {"x"}, "password": {"password2"}, "password2": {"password2"}, "approval": {out["approval"].(string)}}).Header.Get("Location"); !strings.Contains(loc, "notice=added") {
		t.Fatalf("change after confirmation: %s", loc)
	}

	// Replacing the data key keeps only the password typed with it.
	if loc := form("/db/wa/methods/rekey", url.Values{"password": {"password2"}}).Header.Get("Location"); !strings.Contains(loc, "notice=rekeyed") {
		t.Fatalf("rekey: %s", loc)
	}
	r, _ = c.Get(ts.URL + "/db/wa/methods")
	if p := body(t, r); strings.Contains(p, "Desk key") || strings.Contains(p, "Phone") || len(methodIDRE.FindAllString(p, -1)) != 1 {
		t.Fatal("other methods kept after replacing the data key")
	}
	logout()
	if st, _, _ := postJSON(t, c, ts.URL+"/db/wa/webauthn/login/begin", csrf, "", nil); st != http.StatusNotFound {
		t.Fatalf("key login offered without keys: %d", st)
	}
	if loc := form("/db/wa/login", url.Values{"password": {"password2"}}).Header.Get("Location"); loc != "/db/wa/" {
		t.Fatalf("login with the kept password: %s", loc)
	}
}

// Without rp_id, keys and passkeys are neither offered nor accepted.
func TestWebAuthnOff(t *testing.T) {
	ts, _ := newTestServer(t)
	c := client(t, ts)
	csrf := login(t, ts, c)
	c.PostForm(ts.URL+"/", url.Values{"name": {"plain"}, "password": {"password1"}, "password2": {"password1"}, "csrf": {csrf}})
	c.PostForm(ts.URL+"/db/plain/login", url.Values{"password": {"password1"}, "csrf": {csrf}})
	r, _ := c.Get(ts.URL + "/db/plain/methods?dialog=newmethod-passkey")
	if p := body(t, r); strings.Contains(p, `data-webauthn="register"`) || !strings.Contains(p, "general.webauthn.rp_id") {
		t.Fatal("keys offered without rp_id")
	}
	if st, _, _ := postJSON(t, c, ts.URL+"/db/plain/webauthn/register/begin", csrf, "application/x-www-form-urlencoded",
		[]byte("type=passkey&label=x")); st != http.StatusNotFound {
		t.Fatalf("register without rp_id: %d", st)
	}
}

// A setting changes only within 2 minutes of a login or confirmation;
// outside of it the page asks to authenticate and the change waits.
func TestOptionsReauth(t *testing.T) {
	ts, _ := newTestServer(t)
	c := client(t, ts)
	csrf := login(t, ts, c)
	c.PostForm(ts.URL+"/", url.Values{"name": {"ra"}, "password": {"password1"}, "password2": {"password1"}, "csrf": {csrf}})
	session.ConfirmFor = 0
	t.Cleanup(func() { session.ConfirmFor = 2 * time.Minute })
	c.PostForm(ts.URL+"/db/ra/login", url.Values{"password": {"password1"}, "csrf": {csrf}})
	set := func() string {
		r, _ := c.PostForm(ts.URL+"/db/ra/options/expert", url.Values{"value": {"yes"}, "csrf": {csrf}})
		return r.Header.Get("Location")
	}
	if loc := set(); loc != "/db/ra/options?edit=expert&reauth=1" {
		t.Fatalf("change without confirmation: %s", loc)
	}
	r, _ := c.Get(ts.URL + "/db/ra/options?edit=expert&reauth=1")
	if p := body(t, r); !strings.Contains(p, `id="reauth" aria-labelledby="reauth-h" open data-autoopen`) ||
		!strings.Contains(p, `id="opt-expert" aria-labelledby="opt-expert-h" open data-autoopen`) || strings.Contains(p, "data-reauth-key") {
		t.Fatal("the page does not ask to authenticate")
	}
	session.ConfirmFor = 2 * time.Minute
	r, _ = c.PostForm(ts.URL+"/db/ra/auth", url.Values{"password": {"wrong password"}, "back": {"/db/ra/options"}, "csrf": {csrf}})
	if loc := r.Header.Get("Location"); loc != "/db/ra/options?reauth=1&reauth_error=confirm_password" {
		t.Fatalf("wrong password: %s", loc)
	}
	r, _ = c.Get(ts.URL + loc(r))
	if p := body(t, r); !strings.Contains(p, "That password does not open this database.") {
		t.Fatal("wrong password not reported")
	}
	if st, out, _ := postJSON(t, c, ts.URL+"/db/ra/auth", csrf, "application/x-www-form-urlencoded", []byte("password=password1")); st != http.StatusOK || out["confirmed"] != true {
		t.Fatalf("confirm: %d %v", st, out)
	}
	if loc := set(); loc != "/db/ra/options?notice=saved&key=expert" {
		t.Fatalf("change after confirmation: %s", loc)
	}
}

func loc(r *http.Response) string { return r.Header.Get("Location") }
