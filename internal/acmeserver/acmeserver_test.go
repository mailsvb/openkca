package acmeserver

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	client "golang.org/x/crypto/acme"

	"github.com/mailsvb/openkca/internal/acme"
	"github.com/mailsvb/openkca/internal/background"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/store"
	"github.com/mailsvb/openkca/internal/vault"
)

const password = "password1"

// fixture is an ACME server whose database "dev" is open in the background
// with a root CA, an issuing CA and the connector "web".
type fixture struct {
	t      *testing.T
	ts     *httptest.Server
	h      *Handler
	bg     *background.Holder
	d      *background.Database
	c      *db.Connector
	root   int64
	secure atomic.Bool
	ip     atomic.Value // string: the clients' address
}

func newFixture(t *testing.T, mod func(*acme.Config)) *fixture {
	t.Helper()
	ctx := context.Background()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Create(ctx, "dev", []byte(password), vault.Default); err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t}
	if f.bg, err = background.Open(ctx, st, []string{"dev"}, background.Secrets(map[string][]byte{"dev": []byte(password)})); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.bg.Close)
	f.d = f.bg.Get("dev")
	ca := func(name string, signer int64) int64 {
		id, err := f.d.Handle.Issue(ctx, store.IssueParams{Name: name, Subject: []pki.DNAttr{{Name: "CN", Value: name}},
			NewKey: &pki.KeySpec{Type: "EC", Curve: "P-256"}, NotBefore: time.Now().Add(-time.Hour), SignerID: signer,
			NotAfter: time.Now().AddDate(2, 0, 0), Hash: "sha256",
			Ext: pki.ExtSpec{CA: 1, BCCritical: true, SubKey: true, AuthKey: true, KeyUse: 1<<5 | 1<<6, KUCritical: true}}, f.d.Keyring())
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	f.root = ca("Root CA", 0)
	issuing := ca("Issuing CA", f.root)
	f.c = &db.Connector{Type: db.ConnectorACME, Name: "Web servers", Label: "web", CAID: issuing, Enabled: true}
	f.configure(mod)
	f.secure.Store(true)
	f.ip.Store("192.0.2.1")
	f.h = New(Options{Background: f.bg, Log: slog.New(slog.DiscardHandler), ClientIP: func(*http.Request) string { return f.ip.Load().(string) },
		Secure: func(*http.Request) bool { return f.secure.Load() }})
	f.ts = httptest.NewTLSServer(f.h)
	t.Cleanup(f.ts.Close)
	return f
}

// configure saves the connector with the default settings as changed by
// mod.
func (f *fixture) configure(mod func(*acme.Config)) {
	f.t.Helper()
	cfg := acme.Default()
	if mod != nil {
		mod(&cfg)
	}
	if r := cfg.Validate(); len(r) > 0 {
		f.t.Fatal(r)
	}
	b, err := cfg.Marshal()
	if err != nil {
		f.t.Fatal(err)
	}
	f.c.Config = string(b)
	if err := f.d.Handle.SaveConnector(context.Background(), f.c, ""); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) url(path string) string { return f.ts.URL + "/acme/web/" + path }

func ecKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func (f *fixture) client(key crypto.Signer) *client.Client {
	return &client.Client{Key: key, HTTPClient: f.ts.Client(), DirectoryURL: f.url("directory")}
}

// registered is a client with an account.
func (f *fixture) registered() *client.Client {
	f.t.Helper()
	c := f.client(ecKey(f.t))
	if _, err := c.Register(context.Background(), &client.Account{Contact: []string{"mailto:admin@example.com"}}, client.AcceptTOS); err != nil {
		f.t.Fatal(err)
	}
	return c
}

// wantProblem checks an error of the client for an ACME error type.
func wantProblem(t *testing.T, err error, typ string) {
	t.Helper()
	var e *client.Error
	if !errors.As(err, &e) || e.ProblemType != store.ACMEErrPrefix+typ {
		t.Errorf("error %v, want %s", err, typ)
	}
}

var b64 = base64.RawURLEncoding

func jwk(k *ecdsa.PrivateKey) string {
	b, _ := k.PublicKey.Bytes()
	return fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":%q,"y":%q}`, b64.EncodeToString(b[1:33]), b64.EncodeToString(b[33:]))
}

// sign makes a signed request with an arbitrary protected header.
func sign(k *ecdsa.PrivateKey, header map[string]any, payload string) []byte {
	head, _ := json.Marshal(header)
	in := b64.EncodeToString(head) + "." + b64.EncodeToString([]byte(payload))
	sum := sha256.Sum256([]byte(in))
	r, s, _ := ecdsa.Sign(rand.Reader, k, sum[:])
	sig := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	b, _ := json.Marshal(map[string]string{"protected": b64.EncodeToString(head), "payload": b64.EncodeToString([]byte(payload)),
		"signature": b64.EncodeToString(sig)})
	return b
}

type answer struct {
	status int
	header http.Header
	typ    string // the ACME error type, "" for none
	body   []byte
}

func (f *fixture) nonce() string {
	f.t.Helper()
	r, err := f.ts.Client().Head(f.url("new-nonce"))
	if err != nil {
		f.t.Fatal(err)
	}
	r.Body.Close()
	return r.Header.Get("Replay-Nonce")
}

func (f *fixture) post(url string, body []byte) answer {
	f.t.Helper()
	r, err := f.ts.Client().Post(url, "application/jose+json", bytes.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	var p struct{ Type string }
	json.Unmarshal(b, &p)
	return answer{r.StatusCode, r.Header, strings.TrimPrefix(p.Type, store.ACMEErrPrefix), b}
}

func TestDirectory(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(c *acme.Config) { c.Terms = "https://ca.example.org/terms" })
	d, err := f.client(ecKey(t)).Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if d.OrderURL != f.url("new-order") || d.KeyChangeURL != f.url("key-change") || d.Terms != "https://ca.example.org/terms" ||
		d.ExternalAccountRequired {
		t.Errorf("directory: %+v", d)
	}
	get := func(url string) *http.Response {
		t.Helper()
		r, err := f.ts.Client().Get(url)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r
	}
	for path, want := range map[string]int{"new-nonce": 204, "new-account": 405, "nothing": 404, "acct": 404, "acct/": 404, "": 404} {
		if r := get(f.url(path)); r.StatusCode != want {
			t.Errorf("GET %s: %d, want %d", path, r.StatusCode, want)
		}
	}
	if r := get(f.url("new-nonce")); r.Header.Get("Replay-Nonce") == "" || r.Header.Get("Cache-Control") != "no-store" ||
		!strings.Contains(r.Header.Get("Link"), `/acme/web/directory>;rel="index"`) {
		t.Errorf("new-nonce headers: %v", r.Header)
	}
	if r := get(f.ts.URL + "/acme/other/directory"); r.StatusCode != 404 {
		t.Errorf("unknown label: %d", r.StatusCode)
	}
	f.secure.Store(false)
	if r := get(f.url("directory")); r.StatusCode != 403 {
		t.Errorf("without TLS: %d", r.StatusCode)
	}
	f.secure.Store(true)

	// A configured address replaces the request's.
	f.h.opt.BaseURL = "https://ca.example.org"
	f.configure(nil)
	if d, err := f.client(ecKey(t)).Discover(context.Background()); err != nil || d.NonceURL != "https://ca.example.org/acme/web/new-nonce" ||
		d.Terms != "https://ca.example.org/tos" {
		t.Errorf("directory with a base URL: %+v %v", d, err)
	}
	f.h.opt.BaseURL = ""
	if d, err := f.client(ecKey(t)).Discover(context.Background()); err != nil || d.Terms != f.ts.URL+"/tos" {
		t.Errorf("directory with the built-in terms: %+v %v", d, err)
	}

	f.c.Enabled = false
	f.configure(nil)
	if r := get(f.url("directory")); r.StatusCode != 503 {
		t.Errorf("disabled connector: %d", r.StatusCode)
	}
}

func TestAccounts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t, func(c *acme.Config) { c.Terms = "https://ca.example.org/terms" })
	c := f.client(ecKey(t))
	if _, err := c.GetReg(ctx, ""); !errors.Is(err, client.ErrNoAccount) {
		t.Errorf("no account yet: %v", err)
	}
	if _, err := c.Register(ctx, &client.Account{}, func(string) bool { return false }); err == nil {
		t.Error("registered without agreeing to the terms")
	}
	a, err := c.Register(ctx, &client.Account{Contact: []string{"mailto:a@example.com"}}, client.AcceptTOS)
	if err != nil {
		t.Fatal(err)
	}
	if a.Status != "valid" || len(a.Contact) != 1 || !strings.HasPrefix(a.URI, f.url("acct/")) {
		t.Errorf("account: %+v", a)
	}
	// Registering again finds it.
	if _, err := f.client(c.Key).Register(ctx, &client.Account{}, client.AcceptTOS); !errors.Is(err, client.ErrAccountAlreadyExists) {
		t.Errorf("registered twice: %v", err)
	}
	if a, err = c.UpdateReg(ctx, &client.Account{Contact: []string{"mailto:b@example.com", "mailto:c@example.com"}}); err != nil || len(a.Contact) != 2 {
		t.Errorf("update: %+v %v", a, err)
	}
	for contact, typ := range map[string]string{"tel:+49123": "unsupportedContact", "mailto:nobody": "invalidContact",
		"mailto:a@example.com?subject=x": "invalidContact", "mailto:a@example.com,b@example.com": "invalidContact"} {
		_, err := c.UpdateReg(ctx, &client.Account{Contact: []string{contact}})
		wantProblem(t, err, typ)
	}

	// Key change: the old key is out, the new one is the same account.
	old, key := c.Key, ecKey(t)
	if err := c.AccountKeyRollover(ctx, key); err != nil {
		t.Fatal(err)
	}
	if got, err := f.client(key).GetReg(ctx, ""); err != nil || got.URI != a.URI {
		t.Errorf("account by the new key: %+v %v", got, err)
	}
	if _, err := f.client(old).GetReg(ctx, ""); !errors.Is(err, client.ErrNoAccount) {
		t.Errorf("account by the old key: %v", err)
	}
	other := f.registered()
	if err := c.AccountKeyRollover(ctx, other.Key); err == nil {
		t.Error("took over the key of another account")
	}

	// Disabled in OpenKCA, and enabled again.
	l, err := f.d.Handle.DB.ACME().Accounts(ctx, f.c.ID)
	if err != nil || len(l) != 2 {
		t.Fatalf("%d accounts, %v", len(l), err)
	}
	if err := f.d.Handle.DisableACMEAccount(ctx, f.c, l[1]); err != nil {
		t.Fatal(err)
	}
	_, err = c.UpdateReg(ctx, &client.Account{})
	wantProblem(t, err, "unauthorized")
	_, err = f.client(key).GetReg(ctx, "")
	wantProblem(t, err, "unauthorized")
	if err := f.d.Handle.EnableACMEAccount(ctx, f.c, l[1]); err != nil {
		t.Fatal(err)
	}
	if _, err := c.UpdateReg(ctx, &client.Account{Contact: []string{}}); err != nil {
		t.Errorf("enabled again: %v", err)
	}
	if err := c.DeactivateReg(ctx); err != nil {
		t.Fatal(err)
	}
	_, err = f.client(key).Register(ctx, &client.Account{}, client.AcceptTOS)
	wantProblem(t, err, "unauthorized")
}

// TestTermsOptional registers with and without agreeing to the terms where
// that is optional; what the client said is recorded.
func TestTermsOptional(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t, func(c *acme.Config) { c.TermsRequired = false })
	agreed := func() bool {
		t.Helper()
		l, err := f.d.Handle.DB.ACME().Accounts(ctx, f.c.ID)
		if err != nil || len(l) == 0 {
			t.Fatalf("%d accounts, %v", len(l), err)
		}
		return l[0].Terms
	}
	if _, err := f.client(ecKey(t)).Register(ctx, &client.Account{}, func(string) bool { return false }); err != nil || agreed() {
		t.Errorf("without agreeing: %v, recorded as agreed: %v", err, agreed())
	}
	if _, err := f.client(ecKey(t)).Register(ctx, &client.Account{}, client.AcceptTOS); err != nil || !agreed() {
		t.Errorf("agreeing: %v, recorded as agreed: %v", err, agreed())
	}
}

func TestExternalAccountBinding(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t, nil)
	early := f.registered()
	f.configure(func(c *acme.Config) { c.EAB = true })
	newKey := func(name string) *client.ExternalAccountBinding {
		t.Helper()
		k, secret, err := f.d.Handle.CreateEABKey(ctx, f.c, name, f.d.Keyring())
		if err != nil {
			t.Fatal(err)
		}
		return &client.ExternalAccountBinding{KID: k.UUID, Key: secret}
	}
	register := func(c *client.Client, b *client.ExternalAccountBinding) error {
		_, err := c.Register(ctx, &client.Account{ExternalAccountBinding: b}, client.AcceptTOS)
		return err
	}
	if d, err := f.client(ecKey(t)).Discover(ctx); err != nil || !d.ExternalAccountRequired {
		t.Errorf("directory: %+v %v", d, err)
	}
	wantProblem(t, register(f.client(ecKey(t)), nil), "externalAccountRequired")
	b := newKey("one")
	wantProblem(t, register(f.client(ecKey(t)), &client.ExternalAccountBinding{KID: b.KID, Key: []byte("wrong")}), "unauthorized")
	wantProblem(t, register(f.client(ecKey(t)), &client.ExternalAccountBinding{KID: "nobody", Key: b.Key}), "unauthorized")
	c := f.client(ecKey(t))
	if err := register(c, b); err != nil {
		t.Fatal(err)
	}
	wantProblem(t, register(f.client(ecKey(t)), b), "unauthorized") // used up
	if err := register(f.client(c.Key), nil); !errors.Is(err, client.ErrAccountAlreadyExists) {
		t.Errorf("the bound account again: %v", err)
	}

	// The account from before is locked out until it registers with a key.
	_, err := early.UpdateReg(ctx, &client.Account{})
	wantProblem(t, err, "externalAccountRequired")
	if err := register(f.client(early.Key), newKey("two")); !errors.Is(err, client.ErrAccountAlreadyExists) {
		t.Errorf("binding an existing account: %v", err)
	}
	if _, err := early.UpdateReg(ctx, &client.Account{}); err != nil {
		t.Errorf("after binding: %v", err)
	}
	l, _ := f.d.Handle.DB.ACME().Accounts(ctx, f.c.ID)
	if len(l) != 2 || l[0].EABName != "one" || l[1].EABName != "two" {
		t.Errorf("accounts: %+v", l)
	}
}

// TestRequests sends requests a proper client never makes.
func TestRequests(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	c := f.registered()
	key := c.Key.(*ecdsa.PrivateKey)
	accounts, _ := f.d.Handle.DB.ACME().Accounts(context.Background(), f.c.ID)
	kid := f.url("acct/" + accounts[0].UUID)
	head := func(mod map[string]any) map[string]any {
		h := map[string]any{"alg": "ES256", "kid": kid, "nonce": f.nonce(), "url": kid}
		for k, v := range mod {
			if v == nil {
				delete(h, k)
			} else {
				h[k] = v
			}
		}
		return h
	}
	newAccount := f.url("new-account")
	n := f.nonce()
	if a := f.post(kid, sign(key, head(map[string]any{"nonce": n}), "")); a.status != 200 {
		t.Fatalf("proper request: %d %s", a.status, a.body)
	}
	rawKey := json.RawMessage(jwk(key))
	for _, tt := range []struct {
		name string
		url  string
		body []byte
		want string
	}{
		{"nonce used", kid, sign(key, head(map[string]any{"nonce": n}), ""), "badNonce"},
		{"nonce made up", kid, sign(key, head(map[string]any{"nonce": "AAAA"}), ""), "badNonce"},
		{"no nonce", kid, sign(key, head(map[string]any{"nonce": nil}), ""), "badNonce"},
		{"other address", kid, sign(key, head(map[string]any{"url": newAccount}), ""), "unauthorized"},
		{"other key", kid, sign(ecKey(t), head(nil), ""), "unauthorized"},
		{"other algorithm", kid, sign(key, head(map[string]any{"alg": "HS256"}), ""), "badSignatureAlgorithm"},
		{"no algorithm", kid, sign(key, head(map[string]any{"alg": "none"}), ""), "badSignatureAlgorithm"},
		{"key instead of account", kid, sign(key, head(map[string]any{"kid": nil, "jwk": rawKey}), ""), "malformed"},
		{"account instead of key", newAccount, sign(key, head(map[string]any{"url": newAccount}), "{}"), "malformed"},
		{"unknown account", kid, sign(key, head(map[string]any{"kid": f.url("acct/x")}), ""), "accountDoesNotExist"},
		{"account elsewhere", kid, sign(key, head(map[string]any{"kid": "https://other/acct/" + accounts[0].UUID}), ""), "accountDoesNotExist"},
		{"not signed", kid, []byte(`{}`), "malformed"},
		{"payload no object", kid, sign(key, head(nil), "[1]"), "malformed"},
		{"reactivated", kid, sign(key, head(nil), `{"status":"revoked"}`), "malformed"},
	} {
		a := f.post(tt.url, tt.body)
		if a.typ != tt.want {
			t.Errorf("%s: %d %s, want %s", tt.name, a.status, a.body, tt.want)
		}
		if a.header.Get("Replay-Nonce") == "" || a.header.Get("Content-Type") != "application/problem+json" {
			t.Errorf("%s: headers %v", tt.name, a.header)
		}
	}
	r, err := f.ts.Client().Post(kid, "application/json", bytes.NewReader(sign(key, head(nil), "")))
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("content type: %d", r.StatusCode)
	}
	if a := f.post(kid, bytes.Repeat([]byte("x"), maxBody+1)); a.status != http.StatusRequestEntityTooLarge {
		t.Errorf("large request: %d", a.status)
	}

	// Another account's page.
	other := f.registered()
	h := head(nil)
	l, _ := f.d.Handle.DB.ACME().Accounts(context.Background(), f.c.ID)
	h["kid"] = f.url("acct/" + l[0].UUID)
	if a := f.post(kid, sign(other.Key.(*ecdsa.PrivateKey), h, "")); a.typ != "unauthorized" {
		t.Errorf("another account: %d %s", a.status, a.body)
	}

	// Refused signatures block the address, not the others.
	f.ip.Store("192.0.2.2")
	blocked := false
	for range 25 {
		blocked = blocked || f.post(kid, sign(ecKey(t), head(nil), "")).status == http.StatusTooManyRequests
	}
	if !blocked {
		t.Error("refused signatures are not limited")
	}
	f.ip.Store("192.0.2.3")
	if a := f.post(kid, sign(key, head(nil), "")); a.status != 200 {
		t.Errorf("another address: %d %s", a.status, a.body)
	}
}

func TestNonces(t *testing.T) {
	t.Parallel()
	var n nonces
	now := time.Now()
	a, b := n.make(now), n.make(now)
	if a == b || !n.use(a, now) || n.use(a, now) || n.use("", now) {
		t.Error("a nonce works exactly once")
	}
	if n.use(b, now.Add(2*nonceLifetime)) {
		t.Error("an old nonce works")
	}
	first := n.make(now)
	for range maxNonces {
		n.make(now)
	}
	if len(n.queue) > maxNonces || len(n.valid) > maxNonces || n.use(first, now) {
		t.Errorf("%d nonces kept", len(n.valid))
	}
}
