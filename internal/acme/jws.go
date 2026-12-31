package acme

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// Algorithms lists the signature algorithms accepted for account keys.
// "Ed25519" is the newer name of "EdDSA" with such a key (RFC 9864).
var Algorithms = []string{"RS256", "ES256", "ES384", "ES512", "Ed25519", "EdDSA", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}

// JWS errors a server answers differently.
var (
	ErrAlgorithm = errors.New("the signature algorithm is not supported")
	ErrKey       = errors.New("the public key is not supported")
	ErrSignature = errors.New("the signature is invalid")
)

const (
	minRSABits = 2048
	maxRSABits = 8192 // verification gets slow beyond
)

// b64 is base64url without padding (RFC 7515, 2), refusing stray bits.
var b64 = base64.RawURLEncoding.Strict()

// JWK is a public key as a JSON Web Key (RFC 7517).
type JWK struct {
	Key        crypto.PublicKey // *rsa.PublicKey, *ecdsa.PublicKey, ed25519.PublicKey or *mldsa.PublicKey
	JSON       string           // canonical form: the required members, sorted (RFC 7638)
	Thumbprint string           // SHA-256 of JSON, base64url
}

// SPKI returns the key as DER SubjectPublicKeyInfo.
func (k *JWK) SPKI() []byte {
	der, _ := x509.MarshalPKIXPublicKey(k.Key)
	return der
}

// Type names the kind of key: "RSA 2048", "ECDSA P-256", "Ed25519",
// "ML-DSA-65".
func (k *JWK) Type() string {
	switch pub := k.Key.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", pub.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + pub.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	case *mldsa.PublicKey:
		return pub.Parameters().String()
	}
	return ""
}

// mldsaSets are the ML-DSA parameter sets by their JOSE name (RFC 9964).
var mldsaSets = map[string]mldsa.Parameters{"ML-DSA-44": mldsa.MLDSA44(), "ML-DSA-65": mldsa.MLDSA65(), "ML-DSA-87": mldsa.MLDSA87()}

var ecCurves = map[string]elliptic.Curve{"P-256": elliptic.P256(), "P-384": elliptic.P384(), "P-521": elliptic.P521()}

// ParseJWK reads a public key. Private and symmetric keys, small RSA keys
// and other curves are refused.
func ParseJWK(b []byte) (*JWK, error) {
	var j struct{ Kty, Alg, Crv, N, E, X, Y, Pub, D, K, Priv string }
	if err := json.Unmarshal(b, &j); err != nil {
		return nil, fmt.Errorf("%w: malformed JWK", ErrKey)
	}
	if j.D != "" || j.K != "" || j.Priv != "" {
		return nil, fmt.Errorf("%w: it holds a secret", ErrKey)
	}
	k := &JWK{}
	switch j.Kty {
	case "RSA":
		n, err := b64.DecodeString(j.N)
		e, err2 := b64.DecodeString(j.E)
		if err != nil || err2 != nil || len(n) == 0 || n[0] == 0 || len(e) == 0 || len(e) > 4 {
			return nil, fmt.Errorf("%w: malformed RSA key", ErrKey)
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if bits := pub.N.BitLen(); bits < minRSABits || bits > maxRSABits {
			return nil, fmt.Errorf("%w: RSA keys must have %d to %d bits", ErrKey, minRSABits, maxRSABits)
		}
		if pub.E < 3 || pub.E%2 == 0 || pub.E > 1<<31-1 || pub.N.Bit(0) == 0 {
			return nil, fmt.Errorf("%w: malformed RSA key", ErrKey)
		}
		k.Key, k.JSON = pub, fmt.Sprintf(`{"e":%q,"kty":"RSA","n":%q}`, b64.EncodeToString(big.NewInt(int64(pub.E)).Bytes()), b64.EncodeToString(n))
	case "EC":
		curve := ecCurves[j.Crv]
		if curve == nil {
			return nil, fmt.Errorf("%w: EC keys must be on P-256, P-384 or P-521", ErrKey)
		}
		x, err := b64.DecodeString(j.X)
		y, err2 := b64.DecodeString(j.Y)
		size := (curve.Params().BitSize + 7) / 8
		if err != nil || err2 != nil || len(x) != size || len(y) != size {
			return nil, fmt.Errorf("%w: malformed EC key", ErrKey)
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, bytes.Join([][]byte{{4}, x, y}, nil))
		if err != nil {
			return nil, fmt.Errorf("%w: the EC key is not on its curve", ErrKey)
		}
		k.Key, k.JSON = pub, fmt.Sprintf(`{"crv":%q,"kty":"EC","x":%q,"y":%q}`, j.Crv,
			b64.EncodeToString(x), b64.EncodeToString(y))
	case "OKP":
		x, err := b64.DecodeString(j.X)
		if j.Crv != "Ed25519" || err != nil || len(x) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: OKP keys must be Ed25519", ErrKey)
		}
		k.Key, k.JSON = ed25519.PublicKey(x), fmt.Sprintf(`{"crv":"Ed25519","kty":"OKP","x":%q}`, b64.EncodeToString(x))
	case "AKP": // its algorithm is part of the key (RFC 9964, 3)
		set, ok := mldsaSets[j.Alg]
		if !ok {
			return nil, fmt.Errorf("%w: AKP keys must be ML-DSA-44, ML-DSA-65 or ML-DSA-87", ErrKey)
		}
		b, err := b64.DecodeString(j.Pub)
		if err != nil || len(b) != set.PublicKeySize() {
			return nil, fmt.Errorf("%w: malformed %s key", ErrKey, j.Alg)
		}
		pub, err := mldsa.NewPublicKey(set, b)
		if err != nil {
			return nil, fmt.Errorf("%w: malformed %s key", ErrKey, j.Alg)
		}
		k.Key, k.JSON = pub, fmt.Sprintf(`{"alg":%q,"kty":"AKP","pub":%q}`, j.Alg, b64.EncodeToString(b))
	default:
		return nil, fmt.Errorf("%w: unknown key type %q", ErrKey, j.Kty)
	}
	sum := sha256.Sum256([]byte(k.JSON))
	k.Thumbprint = b64.EncodeToString(sum[:])
	return k, nil
}

// JWS is a signed request in the flattened JSON serialization (RFC 8555,
// 6.2). Nothing in it can be trusted before Verify or VerifyMAC.
type JWS struct {
	Alg     string
	Nonce   string
	URL     string
	KID     string          // the account's URL or a binding key's ID
	JWK     json.RawMessage // the signer's key; either KID or JWK is set
	Payload []byte          // empty for POST-as-GET

	signed, sig []byte
}

// ParseJWS reads a signed request.
func ParseJWS(b []byte) (*JWS, error) {
	var m struct {
		Protected  *string         `json:"protected"`
		Payload    *string         `json:"payload"`
		Signature  *string         `json:"signature"`
		Header     json.RawMessage `json:"header"`
		Signatures json.RawMessage `json:"signatures"`
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, errors.New("the request is not a JSON Web Signature")
	}
	if m.Header != nil || m.Signatures != nil {
		return nil, errors.New("unprotected headers and more than one signature are not allowed")
	}
	if m.Protected == nil || m.Payload == nil || m.Signature == nil {
		return nil, errors.New("the JSON Web Signature is incomplete")
	}
	head, err := b64.DecodeString(*m.Protected)
	payload, err2 := b64.DecodeString(*m.Payload)
	sig, err3 := b64.DecodeString(*m.Signature)
	if errors.Join(err, err2, err3) != nil {
		return nil, errors.New("the JSON Web Signature is not base64url without padding")
	}
	var h struct {
		Alg   string          `json:"alg"`
		Nonce string          `json:"nonce"`
		URL   string          `json:"url"`
		KID   string          `json:"kid"`
		JWK   json.RawMessage `json:"jwk"`
		Crit  json.RawMessage `json:"crit"`
		B64   json.RawMessage `json:"b64"`
	}
	if err := json.Unmarshal(head, &h); err != nil {
		return nil, errors.New("the protected header is malformed")
	}
	if h.Crit != nil || h.B64 != nil {
		return nil, errors.New("the protected header uses extensions that are not supported")
	}
	if (h.KID != "") == (h.JWK != nil) {
		return nil, errors.New(`the protected header needs either "kid" or "jwk"`)
	}
	return &JWS{Alg: h.Alg, Nonce: h.Nonce, URL: h.URL, KID: h.KID, JWK: h.JWK, Payload: payload,
		signed: []byte(*m.Protected + "." + *m.Payload), sig: sig}, nil
}

// ParseCompact reads a signed token in the compact serialization (a JWT).
// Unlike ParseJWS it takes one that does not name its signer's key.
func ParseCompact(token string) (*JWS, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("the token does not have three parts")
	}
	head, err := b64.DecodeString(parts[0])
	payload, err2 := b64.DecodeString(parts[1])
	sig, err3 := b64.DecodeString(parts[2])
	if errors.Join(err, err2, err3) != nil {
		return nil, errors.New("the token is not base64url without padding")
	}
	var h struct {
		Alg  string          `json:"alg"`
		JWK  json.RawMessage `json:"jwk"`
		Crit json.RawMessage `json:"crit"`
	}
	if err := json.Unmarshal(head, &h); err != nil {
		return nil, errors.New("the token's header is malformed")
	}
	if h.Crit != nil {
		return nil, errors.New("the token uses extensions that are not supported")
	}
	return &JWS{Alg: h.Alg, JWK: h.JWK, Payload: payload, signed: []byte(parts[0] + "." + parts[1]), sig: sig}, nil
}

// Verify checks the signature with the key k, whose type decides which
// algorithm is right.
func (j *JWS) Verify(k *JWK) error {
	ok := false
	switch pub := k.Key.(type) {
	case *rsa.PublicKey:
		if j.Alg != "RS256" {
			return algErr(j.Alg)
		}
		sum := sha256.Sum256(j.signed)
		ok = rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], j.sig) == nil
	case *ecdsa.PublicKey:
		alg, hash := "ES256", crypto.SHA256
		switch pub.Curve {
		case elliptic.P384():
			alg, hash = "ES384", crypto.SHA384
		case elliptic.P521():
			alg, hash = "ES512", crypto.SHA512
		}
		if j.Alg != alg {
			return algErr(j.Alg)
		}
		// r || s, each as long as the curve's order (RFC 7518, 3.4).
		if size := (pub.Curve.Params().BitSize + 7) / 8; len(j.sig) == 2*size {
			d := hash.New()
			d.Write(j.signed)
			ok = ecdsa.Verify(pub, d.Sum(nil), new(big.Int).SetBytes(j.sig[:size]), new(big.Int).SetBytes(j.sig[size:]))
		}
	case ed25519.PublicKey:
		if j.Alg != "EdDSA" && j.Alg != "Ed25519" {
			return algErr(j.Alg)
		}
		ok = ed25519.Verify(pub, j.signed, j.sig)
	case *mldsa.PublicKey:
		if j.Alg != pub.Parameters().String() {
			return algErr(j.Alg)
		}
		ok = mldsa.Verify(pub, j.signed, j.sig, nil) == nil
	}
	if !ok {
		return ErrSignature
	}
	return nil
}

func algErr(alg string) error { return fmt.Errorf("%w: %q does not fit the key", ErrAlgorithm, alg) }

// VerifyMAC checks an external account binding, whose MAC key both sides
// know (HS256; RFC 8555, 7.3.4).
func (j *JWS) VerifyMAC(secret []byte) error {
	if j.Alg != "HS256" {
		return fmt.Errorf("%w: an external account binding uses HS256", ErrAlgorithm)
	}
	m := hmac.New(sha256.New, secret)
	m.Write(j.signed)
	if len(secret) == 0 || !hmac.Equal(m.Sum(nil), j.sig) {
		return ErrSignature
	}
	return nil
}

// KeyAuthorization is what a client publishes to answer a challenge
// (RFC 8555, 8.1).
func KeyAuthorization(token, thumbprint string) string { return token + "." + thumbprint }

// DNSValue is the TXT record that answers a dns-01 challenge.
func DNSValue(token, thumbprint string) string {
	sum := sha256.Sum256([]byte(KeyAuthorization(token, thumbprint)))
	return b64.EncodeToString(sum[:])
}
