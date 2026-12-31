package dbsc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"testing"
	"time"
)

// proof signs a token as a browser does; withKey adds the public key.
func proof(t *testing.T, key crypto.Signer, challenge string, withKey bool) string {
	t.Helper()
	enc := base64.RawURLEncoding.EncodeToString
	alg, jwk := "", ""
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		b, err := k.PublicKey.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		n := (len(b) - 1) / 2
		alg, jwk = "ES256", fmt.Sprintf(`{"kty":"EC","crv":%q,"x":%q,"y":%q}`, k.Curve.Params().Name, enc(b[1:1+n]), enc(b[1+n:]))
	case *rsa.PrivateKey:
		alg, jwk = "RS256", fmt.Sprintf(`{"kty":"RSA","n":%q,"e":%q}`, enc(k.N.Bytes()), enc(big.NewInt(int64(k.E)).Bytes()))
	}
	head := fmt.Sprintf(`{"alg":%q,"typ":"dbsc+jwt"}`, alg)
	if withKey {
		head = fmt.Sprintf(`{"alg":%q,"typ":"dbsc+jwt","jwk":%s}`, alg, jwk)
	}
	signed := enc([]byte(head)) + "." + enc(fmt.Appendf(nil, `{"jti":%q}`, challenge))
	sum := sha256.Sum256([]byte(signed))
	var sig []byte
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, k, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	case *rsa.PrivateKey:
		sig, _ = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, sum[:])
	}
	return signed + "." + enc(sig)
}

func ecKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestBinding(t *testing.T) {
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string]crypto.Signer{"ES256": ecKey(t), "RS256": rk} {
		t.Run(name, func(t *testing.T) {
			var b Binding
			if !b.Allows("") || b.ID() != "" {
				t.Fatal("a session that is not bound needs a cookie")
			}
			offer := b.Offer()
			for what, p := range map[string]string{
				"no proof":     "",
				"no key":       proof(t, key, offer, false),
				"other device": proof(t, key, offer, true)[:40] + "x" + proof(t, key, offer, true)[41:],
			} {
				if _, err := b.Register(p); !errors.Is(err, ErrProof) {
					t.Errorf("%s: %v", what, err)
				}
			}
			if _, err := b.Register(proof(t, key, "made up", true)); !errors.Is(err, ErrChallenge) {
				t.Errorf("a challenge of its own: %v", err)
			}
			first, err := b.Register(proof(t, key, offer, true))
			if err != nil || b.ID() == "" {
				t.Fatalf("registering: %v", err)
			}
			if !b.Allows("") {
				t.Error("a request on its way during the registration is refused")
			}
			if b.Allows("guess") || !b.Allows("") || !b.Allows(first) || b.Allows("") {
				t.Error("without a cookie it goes on after the browser used its own")
			}

			// Another device cannot take the session over.
			if _, err := b.Register(proof(t, ecKey(t), b.Offer(), true)); !errors.Is(err, ErrProof) {
				t.Errorf("registered twice: %v", err)
			}
			if _, err := b.Refresh(proof(t, ecKey(t), b.Challenge(), false)); !errors.Is(err, ErrProof) {
				t.Errorf("refreshed with another key: %v", err)
			}
			// The key named in a refresh does not count either.
			if _, err := b.Refresh(proof(t, ecKey(t), b.Challenge(), true)); !errors.Is(err, ErrProof) {
				t.Errorf("refreshed with a key of its own: %v", err)
			}

			c := b.Challenge()
			p := proof(t, key, c, false)
			second, err := b.Refresh(p)
			if err != nil || second == first {
				t.Fatalf("refreshing: %v, new cookie: %v", err, second != first)
			}
			if !b.Allows(first) || !b.Allows(second) {
				t.Error("a request with the last cookie, on its way during the refresh, is refused")
			}
			if _, err := b.Refresh(p); !errors.Is(err, ErrChallenge) {
				t.Errorf("a proof used twice: %v", err)
			}
		})
	}
}

// TestAlgorithms refuses the keys that only ACME accounts may have.
func TestAlgorithms(t *testing.T) {
	enc := base64.RawURLEncoding.EncodeToString
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	pq, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	pub := map[string]string{
		"EdDSA":     fmt.Sprintf(`{"kty":"OKP","crv":"Ed25519","x":%q}`, enc(ed.Public().(ed25519.PublicKey))),
		"Ed25519":   fmt.Sprintf(`{"kty":"OKP","crv":"Ed25519","x":%q}`, enc(ed.Public().(ed25519.PublicKey))),
		"ML-DSA-44": fmt.Sprintf(`{"kty":"AKP","alg":"ML-DSA-44","pub":%q}`, enc(pq.PublicKey().Bytes())),
	}
	for alg, jwk := range pub {
		b := &Binding{}
		signed := enc(fmt.Appendf(nil, `{"alg":%q,"typ":"dbsc+jwt","jwk":%s}`, alg, jwk)) + "." + enc(fmt.Appendf(nil, `{"jti":%q}`, b.Offer()))
		sig := ed25519.Sign(ed, []byte(signed))
		if alg == "ML-DSA-44" {
			if sig, err = pq.Sign(rand.Reader, []byte(signed), &mldsa.Options{}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := b.Register(signed + "." + enc(sig)); !errors.Is(err, ErrProof) {
			t.Errorf("%s: %v", alg, err)
		}
	}
}

func TestExpiry(t *testing.T) {
	var b Binding
	key := ecKey(t)
	old := b.Offer()
	b.offered[old] = time.Now()
	if _, err := b.Register(proof(t, key, old, true)); !errors.Is(err, ErrChallenge) {
		t.Fatalf("an old challenge: %v", err)
	}
	first, err := b.Register(proof(t, key, b.Offer(), true))
	if err != nil {
		t.Fatal(err)
	}
	b.grace = b.grace.Add(-inFlight)
	if b.Allows("") {
		t.Error("without a cookie it goes on for ever")
	}
	for h := range b.cookies {
		if left := time.Until(b.cookies[h]); left < CookieLife || left > CookieLife+late {
			t.Errorf("the cookie lasts %v", left)
		}
		b.cookies[h] = time.Now()
	}
	if b.Allows(first) {
		t.Error("an old cookie is taken")
	}
	if _, err := b.Refresh(proof(t, key, b.Challenge(), false)); err != nil || len(b.cookies) != 1 {
		t.Errorf("after the cookie's time: %v, %d cookies kept", err, len(b.cookies))
	}
	// Asking for challenges does not fill the memory, and the last ones hold.
	var c string
	for range 100 {
		c = b.Challenge()
	}
	if len(b.challenges) > maxChallenges {
		t.Errorf("%d challenges", len(b.challenges))
	}
	if _, err := b.Refresh(proof(t, key, c, false)); err != nil {
		t.Error(err)
	}
}

func TestRefusedOnce(t *testing.T) {
	var b Binding
	if !b.Refused("a") || b.Refused("a") || !b.Refused("b") {
		t.Error("not once per address")
	}
	for i := range 100 {
		b.Refused(fmt.Sprint(i))
	}
	if len(b.refused) > 20 {
		t.Errorf("%d addresses", len(b.refused))
	}
}
