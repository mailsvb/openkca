package acmeserver

import (
	"bytes"
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"strings"
	"testing"

	"github.com/mailsvb/openkca/internal/acme"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
)

// pqClient makes requests signed with an ML-DSA key, which the client
// library does not.
type pqClient struct {
	f   *fixture
	key *mldsa.PrivateKey
	kid string
}

func newPQClient(f *fixture, set mldsa.Parameters) *pqClient {
	f.t.Helper()
	k, err := mldsa.GenerateKey(set)
	if err != nil {
		f.t.Fatal(err)
	}
	return &pqClient{f: f, key: k}
}

func (c *pqClient) jwk() map[string]any {
	return map[string]any{"kty": "AKP", "alg": c.key.PublicKey().Parameters().String(), "pub": b64.EncodeToString(c.key.PublicKey().Bytes())}
}

// sign makes a signed request; header is added to the algorithm.
func (c *pqClient) sign(header map[string]any, payload []byte) []byte {
	c.f.t.Helper()
	header["alg"] = c.key.PublicKey().Parameters().String()
	head, _ := json.Marshal(header)
	in := b64.EncodeToString(head) + "." + b64.EncodeToString(payload)
	sig, err := c.key.Sign(rand.Reader, []byte(in), &mldsa.Options{})
	if err != nil {
		c.f.t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]string{"protected": b64.EncodeToString(head), "payload": b64.EncodeToString(payload), "signature": b64.EncodeToString(sig)})
	return b
}

// post sends a request of the account, or signed with the bare key before
// there is one. The payload nil is a POST-as-GET.
func (c *pqClient) post(url string, payload any) answer {
	c.f.t.Helper()
	header := map[string]any{"nonce": c.f.nonce(), "url": url}
	if c.kid != "" {
		header["kid"] = c.kid
	} else {
		header["jwk"] = c.jwk()
	}
	var b []byte
	if payload != nil {
		b, _ = json.Marshal(payload)
	}
	return c.f.post(url, c.sign(header, b))
}

func (c *pqClient) register(payload map[string]any) answer {
	c.f.t.Helper()
	payload["termsOfServiceAgreed"] = true
	a := c.post(c.f.url("new-account"), payload)
	c.kid = a.header.Get("Location")
	return a
}

// issue gets a certificate for a.internal and the key spec.
func (c *pqClient) issue(spec pki.KeySpec) (der []byte, key crypto.Signer) {
	f, ctx := c.f, context.Background()
	f.t.Helper()
	a := c.post(f.url("new-order"), map[string]any{"identifiers": []any{map[string]string{"type": "dns", "value": "a.internal"}}})
	var o struct{ Finalize, Certificate string }
	if json.Unmarshal(a.body, &o); a.status != http.StatusCreated {
		f.t.Fatalf("order: %d %s", a.status, a.body)
	}
	if err := f.d.Handle.AcceptACMEOrder(ctx, f.c, f.stored(a.header.Get("Location"))); err != nil {
		f.t.Fatal(err)
	}
	key, err := pki.GenerateKey(spec)
	if err != nil {
		f.t.Fatal(err)
	}
	exts, err := pki.BuildExtensions(pki.ExtSpec{SubAltName: "DNS:a.internal"}, pki.ExtContext{})
	if err != nil {
		f.t.Fatal(err)
	}
	csr, err := pki.CreateRequest(pki.EmptyName, exts, key, "")
	if err != nil {
		f.t.Fatal(err)
	}
	a = c.post(o.Finalize, map[string]string{"csr": b64.EncodeToString(csr)})
	if json.Unmarshal(a.body, &o); a.status != http.StatusOK || o.Certificate == "" {
		f.t.Fatalf("finalize: %d %s", a.status, a.body)
	}
	a = c.post(o.Certificate, nil)
	p, _ := pem.Decode(a.body)
	if a.status != http.StatusOK || p == nil {
		f.t.Fatalf("certificate: %d %s", a.status, a.body)
	}
	return p.Bytes, key
}

// TestMLDSAAccount uses accounts with ML-DSA keys (RFC 9964) for all there
// is to do.
func TestMLDSAAccount(t *testing.T) {
	t.Parallel()
	for _, set := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		t.Run(set.String(), func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, func(c *acme.Config) { c.Keys.MLDSA = []string{set.String()} })
			c := newPQClient(f, set)
			if a := c.register(map[string]any{}); a.status != http.StatusCreated || c.kid == "" {
				t.Fatalf("register: %d %s", a.status, a.body)
			}
			again := &pqClient{f: f, key: c.key}
			if a := again.register(map[string]any{}); a.status != http.StatusOK || again.kid != c.kid {
				t.Errorf("the same key again: %d %s", a.status, a.body)
			}
			if a := (&pqClient{f: f, key: newPQClient(f, set).key, kid: c.kid}).post(c.kid, nil); a.typ != "unauthorized" {
				t.Errorf("another key: %d %s", a.status, a.body)
			}

			spec := pki.KeySpec{Type: "ML-DSA", Param: set.String()}
			der, _ := c.issue(spec)
			revoke := func(c *pqClient, der []byte, reason int) answer {
				return c.post(f.url("revoke-cert"), map[string]any{"certificate": b64.EncodeToString(der), "reason": reason})
			}
			if a := revoke(c, der, 4); a.status != http.StatusOK {
				t.Errorf("revoke by the account: %d %s", a.status, a.body)
			}
			// With the certificate's own key.
			der, key := c.issue(spec)
			if a := revoke(newPQClient(f, set), der, 1); a.typ != "unauthorized" {
				t.Errorf("revoke with another key: %d %s", a.status, a.body)
			}
			if a := revoke(&pqClient{f: f, key: key.(*mldsa.PrivateKey)}, der, 1); a.status != http.StatusOK {
				t.Errorf("revoke with the certificate's key: %d %s", a.status, a.body)
			}
			if snap, _ := f.d.Handle.Snapshot(t.Context()); len(snap.Revocations) != 2 {
				t.Errorf("revocations: %+v", snap.Revocations)
			}
		})
	}
}

// TestMLDSAKeyChange moves an account from ECDSA to ML-DSA.
func TestMLDSAKeyChange(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	c := f.registered()
	l, err := f.d.Handle.DB.ACME().Accounts(t.Context(), f.c.ID)
	if err != nil || len(l) != 1 {
		t.Fatal(l, err)
	}
	old := ecKey(t)
	if err := c.AccountKeyRollover(t.Context(), old); err != nil {
		t.Fatal(err)
	}
	pq := newPQClient(f, mldsa.MLDSA65())
	kid, url := f.url("acct/"+l[0].UUID), f.url("key-change")
	payload, _ := json.Marshal(map[string]any{"account": kid, "oldKey": json.RawMessage(jwk(old))})
	inner := pq.sign(map[string]any{"url": url, "jwk": pq.jwk()}, payload)
	if a := f.post(url, sign(old, map[string]any{"alg": "ES256", "kid": kid, "nonce": f.nonce(), "url": url}, string(inner))); a.status != http.StatusOK {
		t.Fatalf("key change: %d %s", a.status, a.body)
	}
	pq.kid = kid
	if a := pq.post(kid, nil); a.status != http.StatusOK {
		t.Errorf("with the new key: %d %s", a.status, a.body)
	}
	if a := f.post(kid, sign(old, map[string]any{"alg": "ES256", "kid": kid, "nonce": f.nonce(), "url": kid}, "")); a.typ != "badSignatureAlgorithm" ||
		!bytes.Contains(a.body, []byte(`"ML-DSA-65"`)) {
		t.Errorf("with the old key: %d %s", a.status, a.body)
	}
}

func TestMLDSABinding(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(c *acme.Config) { c.EAB = true })
	k, secret, err := f.d.Handle.CreateEABKey(t.Context(), f.c, "one", db.EABOptions{MaxAccounts: 1}, f.d.Keyring())
	if err != nil {
		t.Fatal(err)
	}
	c := newPQClient(f, mldsa.MLDSA87())
	bind := func(key map[string]any) map[string]any {
		head, _ := json.Marshal(map[string]any{"alg": "HS256", "kid": k.UUID, "url": f.url("new-account")})
		body, _ := json.Marshal(key)
		m := hmac.New(sha256.New, secret)
		m.Write([]byte(b64.EncodeToString(head) + "." + b64.EncodeToString(body)))
		return map[string]any{"externalAccountBinding": map[string]string{"protected": b64.EncodeToString(head),
			"payload": b64.EncodeToString(body), "signature": b64.EncodeToString(m.Sum(nil))}}
	}
	if a := c.register(bind(newPQClient(f, mldsa.MLDSA87()).jwk())); a.typ != "malformed" {
		t.Errorf("binding of another key: %d %s", a.status, a.body)
	}
	if a := c.register(bind(c.jwk())); a.status != http.StatusCreated {
		t.Errorf("register: %d %s", a.status, a.body)
	}
	if l, _ := f.d.Handle.DB.ACME().Accounts(t.Context(), f.c.ID); len(l) != 1 || l[0].EABName != "one" ||
		!strings.HasPrefix(l[0].JWK, `{"alg":"ML-DSA-87","kty":"AKP","pub":"`) {
		t.Errorf("accounts: %+v", l)
	}
	if a := newPQClient(f, mldsa.MLDSA44()).register(map[string]any{}); a.typ != "externalAccountRequired" {
		t.Errorf("without a binding: %d %s", a.status, a.body)
	}
}
