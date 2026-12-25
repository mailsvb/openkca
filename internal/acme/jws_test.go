package acme

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
)

func enc(b []byte) string { return b64.EncodeToString(b) }

func jwkOf(t *testing.T, key crypto.Signer) string {
	t.Helper()
	switch k := key.Public().(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf(`{"kty":"RSA","n":%q,"e":%q,"alg":"RS256"}`, enc(k.N.Bytes()), enc(big.NewInt(int64(k.E)).Bytes()))
	case *ecdsa.PublicKey:
		b, err := k.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		n := (len(b) - 1) / 2
		return fmt.Sprintf(`{"kty":"EC","crv":%q,"y":%q,"x":%q}`, k.Curve.Params().Name, enc(b[1+n:]), enc(b[1:1+n]))
	case ed25519.PublicKey:
		return fmt.Sprintf(`{"kty":"OKP","crv":"Ed25519","x":%q}`, enc(k))
	}
	t.Fatal("key type")
	return ""
}

func sign(t *testing.T, key crypto.Signer, alg, header, payload string) []byte {
	t.Helper()
	input := enc([]byte(header)) + "." + enc([]byte(payload))
	hash := map[string]crypto.Hash{"RS256": crypto.SHA256, "ES256": crypto.SHA256, "ES384": crypto.SHA384, "ES512": crypto.SHA512}[alg]
	var sig []byte
	var err error
	if k, ok := key.(*ecdsa.PrivateKey); ok {
		h := hash.New()
		h.Write([]byte(input))
		r, s, err := ecdsa.Sign(rand.Reader, k, h.Sum(nil))
		if err != nil {
			t.Fatal(err)
		}
		n := (k.Curve.Params().BitSize + 7) / 8
		sig = append(r.FillBytes(make([]byte, n)), s.FillBytes(make([]byte, n))...)
	} else if _, ok := key.(ed25519.PrivateKey); ok {
		sig, err = key.Sign(nil, []byte(input), crypto.Hash(0))
	} else {
		h := hash.New()
		h.Write([]byte(input))
		sig, err = key.Sign(rand.Reader, h.Sum(nil), hash)
	}
	if err != nil {
		t.Fatal(err)
	}
	return []byte(fmt.Sprintf(`{"protected":%q,"payload":%q,"signature":%q}`, enc([]byte(header)), enc([]byte(payload)), enc(sig)))
}

func TestJWS(t *testing.T) {
	ec := func(c elliptic.Curve) crypto.Signer {
		k, err := ecdsa.GenerateKey(c, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	keys := map[string]crypto.Signer{"RS256": rsaKey, "ES256": ec(elliptic.P256()), "ES384": ec(elliptic.P384()),
		"ES512": ec(elliptic.P521()), "EdDSA": edKey}
	for alg, key := range keys {
		raw := jwkOf(t, key)
		k, err := ParseJWK([]byte(raw))
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		if again, err := ParseJWK([]byte(k.JSON)); err != nil || again.Thumbprint != k.Thumbprint || len(k.SPKI()) == 0 {
			t.Errorf("%s: canonical form: %v", alg, err)
		}
		msg := sign(t, key, alg, fmt.Sprintf(`{"alg":%q,"nonce":"n","url":"u","jwk":%s}`, alg, raw), `{"a":1}`)
		j, err := ParseJWS(msg)
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		if err := j.Verify(k); err != nil || j.Nonce != "n" || j.URL != "u" || string(j.Payload) != `{"a":1}` {
			t.Errorf("%s: %v %+v", alg, err, j)
		}
		j.sig[len(j.sig)-1] ^= 1
		if err := j.Verify(k); !errors.Is(err, ErrSignature) {
			t.Errorf("%s: changed signature: %v", alg, err)
		}
		j.sig = nil
		if err := j.Verify(k); !errors.Is(err, ErrSignature) {
			t.Errorf("%s: no signature: %v", alg, err)
		}
		for _, other := range []string{"none", "HS256", "PS256", ""} {
			j.Alg = other
			if err := j.Verify(k); !errors.Is(err, ErrAlgorithm) {
				t.Errorf("%s key, algorithm %q: %v", alg, other, err)
			}
		}
	}
}

// TestThumbprint uses the example of RFC 7638, 3.1.
func TestThumbprint(t *testing.T) {
	k, err := ParseJWK([]byte(`{"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw","e":"AQAB","alg":"RS256","kid":"2011-04-29"}`))
	if err != nil || k.Thumbprint != "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs" {
		t.Errorf("thumbprint: %+v %v", k, err)
	}
}

func TestParseJWKRefused(t *testing.T) {
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	var m map[string]string
	json.Unmarshal([]byte(jwkOf(t, key)), &m)
	offCurve := fmt.Sprintf(`{"kty":"EC","crv":"P-256","x":%q,"y":%q}`, m["x"], m["x"])
	bad := map[string]string{
		"symmetric": `{"kty":"oct","k":"AAAA"}`,
		"private":   strings.Replace(jwkOf(t, key), "{", `{"d":"AAAA",`, 1),
		"off curve": offCurve,
		"P-224":     `{"kty":"EC","crv":"P-224","x":"AA","y":"AA"}`,
		"short":     `{"kty":"EC","crv":"P-256","x":"AA","y":"AA"}`,
		"X25519":    `{"kty":"OKP","crv":"X25519","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`,
		"empty":     `{}`,
		"no object": `7`,
	}
	if small != nil {
		bad["RSA 1024"] = jwkOf(t, small)
	}
	for name, s := range bad {
		if _, err := ParseJWK([]byte(s)); !errors.Is(err, ErrKey) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestParseJWSRefused(t *testing.T) {
	head := func(h string) string {
		return fmt.Sprintf(`{"protected":%q,"payload":"","signature":"AA"}`, enc([]byte(h)))
	}
	for name, s := range map[string]string{
		"not JSON":      "x",
		"incomplete":    `{"protected":"e30","payload":""}`,
		"padding":       `{"protected":"e30=","payload":"","signature":""}`,
		"kid and jwk":   head(`{"alg":"ES256","kid":"a","jwk":{}}`),
		"neither":       head(`{"alg":"ES256"}`),
		"crit":          head(`{"alg":"ES256","kid":"a","crit":["b64"]}`),
		"header":        strings.Replace(head(`{"kid":"a"}`), "{", `{"header":{"kid":"b"},`, 1),
		"general form":  strings.Replace(head(`{"kid":"a"}`), "{", `{"signatures":[],`, 1),
		"header a list": head(`[]`),
	} {
		if _, err := ParseJWS([]byte(s)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestVerifyMAC(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	head, payload := enc([]byte(`{"alg":"HS256","kid":"k","url":"u"}`)), enc([]byte(`{}`))
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(head + "." + payload))
	j, err := ParseJWS([]byte(fmt.Sprintf(`{"protected":%q,"payload":%q,"signature":%q}`, head, payload, enc(m.Sum(nil)))))
	if err != nil {
		t.Fatal(err)
	}
	if err := j.VerifyMAC(secret); err != nil {
		t.Error(err)
	}
	if err := j.VerifyMAC(secret[1:]); !errors.Is(err, ErrSignature) {
		t.Errorf("wrong secret: %v", err)
	}
	if err := j.VerifyMAC(nil); !errors.Is(err, ErrSignature) {
		t.Errorf("no secret: %v", err)
	}
}
