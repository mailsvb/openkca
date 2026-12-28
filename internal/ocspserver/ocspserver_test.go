package ocspserver

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	xocsp "golang.org/x/crypto/ocsp"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/ocsp"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/store"
	"github.com/mailsvb/openkca/internal/vault"
)

// env is a database with a CA, the responder's handler for it, and a web
// server.
type env struct {
	t      *testing.T
	h      *store.Handle
	kr     *vault.Keyring
	rootID int64
	x      []*store.OCSPIndex
	srv    *httptest.Server
	hd     *Handler
}

func newEnv(t *testing.T, key pki.KeySpec) *env {
	t.Helper()
	ctx := context.Background()
	s, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.OCSP = true
	if err := s.Create(ctx, "o", []byte("password"), vault.Params{MemoryKiB: 64, Time: 1, Threads: 1}); err != nil {
		t.Fatal(err)
	}
	e := &env{t: t}
	if e.h, err = s.Acquire(ctx, "o"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.h.Release)
	if e.kr, err = e.h.Unlock(ctx, []byte("password")); err != nil {
		t.Fatal(err)
	}
	e.rootID = e.issue("Root", 0, key)
	if _, err := e.h.RenewOCSPResponders(ctx, e.kr, time.Now()); err != nil {
		t.Fatal(err)
	}
	e.hd = NewFor(func() []*store.OCSPIndex { return e.x }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	e.srv = httptest.NewServer(e.hd)
	t.Cleanup(e.srv.Close)
	return e
}

// refresh makes the index follow the database.
func (e *env) refresh() {
	e.t.Helper()
	x, err := e.h.OCSPIndex(context.Background(), e.kr, nil, time.Now())
	if err != nil {
		e.t.Fatal(err)
	}
	e.x = []*store.OCSPIndex{x}
}

func (e *env) issue(name string, signer int64, key pki.KeySpec) int64 {
	e.t.Helper()
	ext := pki.ExtSpec{CA: 2, AuthKey: true}
	if signer == 0 {
		ext = pki.ExtSpec{CA: 1, SubKey: true, KeyUse: 1<<5 | 1<<6}
	}
	id, err := e.h.Issue(context.Background(), store.IssueParams{Name: name, Subject: []pki.DNAttr{{Name: "CN", Value: name}},
		NewKey: &key, SignerID: signer, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0),
		Hash: pki.HashAuto, Ext: ext}, e.kr)
	if err != nil {
		e.t.Fatal(err)
	}
	return id
}

func (e *env) cert(id int64) *x509.Certificate {
	e.t.Helper()
	snap, err := e.h.Snapshot(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	for _, c := range snap.Certs {
		if c.ID == id {
			x, err := pki.ParseCertificate(c.DER)
			if err != nil {
				e.t.Fatal(err)
			}
			return x
		}
	}
	e.t.Fatal("no certificate", id)
	return nil
}

func (e *env) do(r *http.Request) (*http.Response, []byte) {
	e.t.Helper()
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		e.t.Fatal(err)
	}
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "application/ocsp-response" {
		e.t.Fatalf("%s %v", res.Status, res.Header)
	}
	return res, b
}

func (e *env) post(req []byte) (*http.Response, []byte) {
	e.t.Helper()
	r, _ := http.NewRequest("POST", e.srv.URL+"/ocsp", bytes.NewReader(req))
	r.Header.Set("Content-Type", "application/ocsp-request")
	return e.do(r)
}

func (e *env) get(req []byte, enc func(string) string) (*http.Response, []byte) {
	e.t.Helper()
	r, err := http.NewRequest("GET", e.srv.URL+"/pki/ocsp/"+enc(base64.StdEncoding.EncodeToString(req)), nil)
	if err != nil {
		e.t.Fatal(err)
	}
	return e.do(r)
}

var ec = pki.KeySpec{Type: "EC", Curve: "P-256"}

func TestAnswers(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, ec)
	goodID, badID := e.issue("good", e.rootID, ec), e.issue("bad", e.rootID, ec)
	e.refresh()
	root, good, bad := e.cert(e.rootID), e.cert(goodID), e.cert(badID)
	req := func(nonce []byte, serials ...*big.Int) []byte {
		b, err := ocsp.NewRequest(crypto.SHA1, root, nonce, serials...)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	parse := func(b []byte, c *x509.Certificate) *xocsp.Response {
		t.Helper()
		r, err := xocsp.ParseResponseForCert(b, c, root)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	failed := func(name string, b []byte, status int) {
		t.Helper()
		if !bytes.Equal(b, ocsp.Error(status)) {
			t.Errorf("%s: %x, want status %d", name, b, status)
		}
	}

	res, b := e.post(req(nil, good.SerialNumber))
	if r := parse(b, good); r.Status != xocsp.Good || r.NextUpdate.Sub(r.ThisUpdate) != Validity {
		t.Errorf("good: %+v", r)
	}
	if cc := res.Header.Get("Cache-Control"); !strings.HasPrefix(cc, "max-age=300,") || res.Header.Get("ETag") == "" || res.Header.Get("Expires") == "" {
		t.Errorf("headers %v", res.Header)
	}
	// Every way of writing the base64 gets the same, cached response.
	for name, enc := range map[string]func(string) string{"plain": func(s string) string { return s }, "escaped": url.PathEscape,
		"query escaped": url.QueryEscape, "no padding": func(s string) string { return strings.TrimRight(s, "=") }} {
		if _, g := e.get(req(nil, good.SerialNumber), enc); !bytes.Equal(g, b) {
			t.Errorf("GET %s differs", name)
		}
	}
	// base64 with a slash and a plus, which need the most care
	for n := int64(1); ; n++ {
		r := req(nil, big.NewInt(n<<8|0xff))
		if s := base64.StdEncoding.EncodeToString(r); strings.Contains(s, "/") && strings.Contains(s, "+") {
			if _, g := e.get(r, func(s string) string { return s }); len(g) < 100 {
				t.Errorf("GET %s: %x", s, g)
			}
			break
		}
	}
	// A nonce comes back and is not cached.
	res, b = e.post(req([]byte("0123456789abcdef0123456789abcdef"), good.SerialNumber))
	if r := parse(b, good); r.Status != xocsp.Good || !bytes.Contains(b, []byte("0123456789abcdef0123456789abcdef")) || !strings.HasPrefix(res.Header.Get("Cache-Control"), "no-cache") {
		t.Errorf("nonce: %+v %v", r, res.Header)
	}

	// Revoked: the cached "good" is gone with the new index.
	if _, b := e.post(req(nil, bad.SerialNumber)); parse(b, bad).Status != xocsp.Good {
		t.Fatal("not good before")
	}
	if err := e.h.Revoke(ctx, badID, store.Revocation{Reason: 1}); err != nil {
		t.Fatal(err)
	}
	e.refresh()
	_, b = e.post(req(nil, bad.SerialNumber))
	if r := parse(b, bad); r.Status != xocsp.Revoked || r.RevocationReason != 1 || time.Since(r.RevokedAt) > time.Minute {
		t.Errorf("revoked: %+v", r)
	}
	// Two at once
	_, b = e.post(req(nil, good.SerialNumber, bad.SerialNumber))
	if parse(b, good).Status != xocsp.Good || parse(b, bad).Status != xocsp.Revoked {
		t.Error("two certificates in one request")
	}

	// An unknown serial number, with each setting.
	unknown := &x509.Certificate{SerialNumber: big.NewInt(4711)}
	res, b = e.post(req(nil, unknown.SerialNumber))
	if parse(b, unknown).Status != xocsp.Unknown || !strings.HasPrefix(res.Header.Get("Cache-Control"), "no-cache") {
		t.Error("unknown")
	}
	mode := func(m string) {
		t.Helper()
		if err := e.h.SetOCSPMode(ctx, e.rootID, m); err != nil {
			t.Fatal(err)
		}
		e.refresh()
	}
	mode(db.OCSPRevoked)
	_, b = e.post(req(nil, unknown.SerialNumber))
	if r := parse(b, unknown); r.Status != xocsp.Revoked || r.RevocationReason != 6 || r.RevokedAt.Unix() != 0 {
		t.Errorf("unknown as revoked: %+v", r)
	}
	mode(db.OCSPUnauthorized)
	_, b = e.post(req(nil, unknown.SerialNumber))
	failed("unknown as unauthorized", b, ocsp.Unauthorized)
	if _, b = e.post(req(nil, good.SerialNumber)); parse(b, good).Status != xocsp.Good {
		t.Error("good with the setting unauthorized")
	}
	mode(db.OCSPOff)
	_, b = e.post(req(nil, good.SerialNumber))
	failed("switched off", b, ocsp.Unauthorized)
	mode(db.OCSPUnknown)

	// Another CA, garbage, too large, not ready yet
	other, _ := ocsp.NewRequest(crypto.SHA256, good, nil, big.NewInt(1))
	_, b = e.post(other)
	failed("another CA", b, ocsp.Unauthorized)
	_, b = e.post([]byte("garbage"))
	failed("garbage", b, ocsp.MalformedRequest)
	_, b = e.post(make([]byte, maxRequest+1))
	failed("too large", b, ocsp.MalformedRequest)
	_, b = e.get(nil, func(string) string { return "!!!" })
	failed("GET garbage", b, ocsp.MalformedRequest)
	e.x = append(e.x, nil)
	_, b = e.post(other)
	failed("not ready", b, ocsp.TryLater)
	e.x = e.x[:1]

	if res, err := http.Head(e.srv.URL + "/ocsp/" + url.PathEscape(base64.StdEncoding.EncodeToString(req(nil, good.SerialNumber)))); err != nil || res.StatusCode != 200 || res.ContentLength < 100 {
		t.Errorf("HEAD %v %v", res, err)
	}
	r, _ := http.NewRequest("PUT", e.srv.URL+"/ocsp", nil)
	if res, err := http.DefaultClient.Do(r); err != nil || res.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("PUT %v %v", res, err)
	}

	// All signing slots taken: the client is told to come back.
	for range cap(e.hd.slots) {
		e.hd.slots <- struct{}{}
	}
	ctx2, cancel := context.WithCancel(ctx)
	cancel()
	in, _ := ocsp.ParseRequest(req([]byte("n"), good.SerialNumber))
	failed("busy", e.hd.answer(ctx2, in).der, ocsp.TryLater)
	// but cached answers need no slot
	if _, b := e.post(req(nil, good.SerialNumber)); len(b) > 5 {
		if parse(b, good).Status != xocsp.Good {
			t.Error("cached answer while busy")
		}
	}
}

// TestTwoDatabases: a CA held in two databases is revoked if one says so,
// in whichever order they are asked.
func TestTwoDatabases(t *testing.T) {
	e := newEnv(t, ec)
	leafID := e.issue("leaf", e.rootID, ec)
	e.refresh()
	before := e.x[0]
	if err := e.h.Revoke(context.Background(), leafID, store.Revocation{Reason: 4}); err != nil {
		t.Fatal(err)
	}
	e.refresh()
	after := e.x[0]
	root, leaf := e.cert(e.rootID), e.cert(leafID)
	req, _ := ocsp.NewRequest(crypto.SHA256, root, nil, leaf.SerialNumber)
	for _, x := range [][]*store.OCSPIndex{{before, after}, {after, before}} {
		e.x = x
		_, b := e.post(req)
		if r, err := xocsp.ParseResponseForCert(b, leaf, root); err != nil || r.Status != xocsp.Revoked {
			t.Errorf("%+v %v", r, err)
		}
	}
}

// TestOpenSSL asks with the openssl command, which checks the signature,
// the responder's certificate and its right to sign for the CA.
func TestOpenSSL(t *testing.T) {
	bin, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("no openssl")
	}
	for _, key := range []pki.KeySpec{ec, {Type: "RSA", Bits: 2048}, {Type: "Ed25519"}} {
		t.Run(key.Type, func(t *testing.T) {
			e := newEnv(t, key)
			goodID, badID := e.issue("good", e.rootID, ec), e.issue("bad", e.rootID, ec)
			if err := e.h.Revoke(context.Background(), badID, store.Revocation{Reason: 1}); err != nil {
				t.Fatal(err)
			}
			e.refresh()
			dir := t.TempDir()
			file := func(name string, id int64) string {
				p := filepath.Join(dir, name)
				if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.cert(id).Raw}), 0o600); err != nil {
					t.Fatal(err)
				}
				return p
			}
			ca, good, bad := file("ca.pem", e.rootID), file("good.pem", goodID), file("bad.pem", badID)
			for _, extra := range [][]string{{"-nonce"}, {"-no_nonce"}, {"-sha256"}} {
				args := []string{"ocsp", "-CAfile", ca, "-issuer", ca, "-url", e.srv.URL + "/ocsp", "-timeout", "10"}
				if extra[0] == "-sha256" {
					args = append(args, "-sha256")
				} else {
					args = append(args, extra...)
				}
				args = append(args, "-cert", good, "-cert", bad, "-serial", "0x1267")
				cmd := exec.Command(bin, args...)
				cmd.Env = append(os.Environ(), "no_proxy=127.0.0.1", "NO_PROXY=127.0.0.1")
				out, err := cmd.CombinedOutput()
				s := string(out)
				if err != nil || !strings.Contains(s, "Response verify OK") || !strings.Contains(s, "good.pem: good") ||
					!strings.Contains(s, "bad.pem: revoked") || !strings.Contains(s, "Reason: keyCompromise") || !strings.Contains(s, "0x1267: unknown") {
					t.Errorf("%v: %v\n%s", extra, err, s)
				}
			}
		})
	}
}

func TestIsPath(t *testing.T) {
	for p, want := range map[string]bool{"/ocsp": true, "/pki/ocsp": true, "/ocsp/MEUw": true, "/pki/ocsp/a/b": true, "/ocsp/": true,
		"/": false, "/x.crl": false, "/ocspx": false, "/pki/ocsp.crt": false} {
		if IsPath(p) != want {
			t.Errorf("%s: %v", p, !want)
		}
	}
}

// TestCacheKeptOnIssuance: a certificate from a connector leaves the cached
// responses alone, and is known at once; a revocation empties the cache.
func TestCacheKeptOnIssuance(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, ec)
	goodID := e.issue("good", e.rootID, ec)
	e.refresh()
	root, good := e.cert(e.rootID), e.cert(goodID)
	status := func(c *x509.Certificate) int {
		t.Helper()
		req, err := ocsp.NewRequest(crypto.SHA1, root, nil, c.SerialNumber)
		if err != nil {
			t.Fatal(err)
		}
		_, b := e.post(req)
		r, err := xocsp.ParseResponseForCert(b, c, root)
		if err != nil {
			t.Fatal(err)
		}
		return r.Status
	}
	update := func() {
		t.Helper()
		x, err := e.h.OCSPIndex(ctx, e.kr, e.x[0], time.Now())
		if err != nil {
			t.Fatal(err)
		}
		e.x = []*store.OCSPIndex{x}
	}
	if status(good) != xocsp.Good || len(e.hd.cache) != 1 {
		t.Fatal("the response is not cached")
	}

	key, err := pki.GenerateKey(ec)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.CreateRequest(pki.EmptyName, nil, key, "sha256")
	if err != nil {
		t.Fatal(err)
	}
	id, _, err := e.h.IssueCSR(ctx, store.CSRIssue{Name: "device", CSR: csr, Subject: []pki.DNAttr{{Name: "CN", Value: "device"}},
		Ext: pki.ExtSpec{CA: 2, AuthKey: true}, SignerID: e.rootID, NotBefore: time.Now(), NotAfter: time.Now().AddDate(0, 1, 0)}, e.kr)
	if err != nil {
		t.Fatal(err)
	}
	update()
	if status(e.cert(id)) != xocsp.Good || len(e.hd.cache) != 2 {
		t.Errorf("%d cached responses after an issuance, want both", len(e.hd.cache))
	}

	if err := e.h.Revoke(ctx, goodID, store.Revocation{Reason: 1}); err != nil {
		t.Fatal(err)
	}
	update()
	if status(good) != xocsp.Revoked || len(e.hd.cache) != 1 {
		t.Errorf("%d cached responses after a revocation, want the new one", len(e.hd.cache))
	}
}
