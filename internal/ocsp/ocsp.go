// Package ocsp reads OCSP requests and builds and signs responses (RFC
// 6960, nonces as in RFC 9654). golang.org/x/crypto/ocsp signs with RSA and
// ECDSA only, reads one certificate per request and answers no nonce, so
// this package does what a responder needs with every key OpenKCA signs
// with. Which certificates are revoked is the caller's business.
package ocsp

import (
	"crypto"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/mailsvb/openkca/internal/pki"
)

// Response statuses.
const (
	Successful       = 0
	MalformedRequest = 1
	InternalError    = 2
	TryLater         = 3
	Unauthorized     = 6
)

// Limits on a request.
const (
	MaxCerts = 50  // certificates asked about at once
	MaxNonce = 128 // octets, RFC 9654
)

var (
	oidBasic         = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}
	oidNonce         = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 2}
	oidExtendedRevok = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 9}

	oidSHA1   = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidSHA256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
)

// ErrMalformed means that a request cannot be read.
var ErrMalformed = errors.New("malformed OCSP request")

// CertID names a certificate in a request by its issuer and serial number.
type CertID struct {
	Hash     crypto.Hash // of the issuer's name and key; 0 = one OpenKCA does not know
	NameHash []byte
	KeyHash  []byte
	Serial   *big.Int
	Raw      []byte // as in the request; a response repeats it
}

// Request is a parsed request.
type Request struct {
	Certs []CertID
	Nonce []byte // the extension's value as in the request, nil = none
}

type certID struct {
	Raw       asn1.RawContent
	Algorithm pkix.AlgorithmIdentifier
	NameHash  []byte
	KeyHash   []byte
	Serial    *big.Int
}

type singleRequest struct {
	Cert       certID
	Extensions []pkix.Extension `asn1:"explicit,tag:0,optional"`
}

type tbsRequest struct {
	Version    int           `asn1:"explicit,tag:0,default:0,optional"`
	Requestor  asn1.RawValue `asn1:"explicit,tag:1,optional"`
	Requests   []singleRequest
	Extensions []pkix.Extension `asn1:"explicit,tag:2,optional"`
}

type ocspRequest struct {
	TBS       tbsRequest
	Signature asn1.RawValue `asn1:"explicit,tag:0,optional"`
}

func malformed(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrMalformed, fmt.Sprintf(format, a...))
}

// ParseRequest reads a DER request. A signature on it is ignored: the
// answer is the same for everyone.
func ParseRequest(der []byte) (*Request, error) {
	var in ocspRequest
	rest, err := asn1.Unmarshal(der, &in)
	switch {
	case err != nil:
		return nil, malformed("%v", err)
	case len(rest) > 0:
		return nil, malformed("trailing data")
	case in.TBS.Version != 0:
		return nil, malformed("version %d", in.TBS.Version+1)
	case len(in.TBS.Requests) == 0:
		return nil, malformed("no certificate")
	case len(in.TBS.Requests) > MaxCerts:
		return nil, malformed("more than %d certificates", MaxCerts)
	}
	out := &Request{}
	for _, e := range in.TBS.Extensions {
		switch {
		case e.Id.Equal(oidNonce):
			// An OCTET STRING in the extension's; old clients leave out
			// the inner one.
			nonce := e.Value
			var inner []byte
			if rest, err := asn1.Unmarshal(e.Value, &inner); err == nil && len(rest) == 0 {
				nonce = inner
			}
			if len(nonce) < 1 || len(nonce) > MaxNonce {
				return nil, malformed("a nonce of %d octets", len(nonce))
			}
			out.Nonce = e.Value
		case e.Critical:
			return nil, malformed("unknown critical extension %s", e.Id)
		}
	}
	for _, r := range in.TBS.Requests {
		for _, e := range r.Extensions {
			if e.Critical {
				return nil, malformed("unknown critical extension %s", e.Id)
			}
		}
		if r.Cert.Serial == nil {
			return nil, malformed("no serial number")
		}
		id := CertID{NameHash: r.Cert.NameHash, KeyHash: r.Cert.KeyHash, Serial: r.Cert.Serial, Raw: r.Cert.Raw}
		switch o := r.Cert.Algorithm.Algorithm; {
		case o.Equal(oidSHA1):
			id.Hash = crypto.SHA1
		case o.Equal(oidSHA256):
			id.Hash = crypto.SHA256
		case o.Equal(oidSHA384):
			id.Hash = crypto.SHA384
		case o.Equal(oidSHA512):
			id.Hash = crypto.SHA512
		}
		out.Certs = append(out.Certs, id)
	}
	return out, nil
}

// Hashes are the algorithms issuers are found by.
var Hashes = []crypto.Hash{crypto.SHA1, crypto.SHA256, crypto.SHA384, crypto.SHA512}

func sum(h crypto.Hash, b []byte) []byte {
	switch h {
	case crypto.SHA1:
		s := sha1.Sum(b)
		return s[:]
	case crypto.SHA256:
		s := sha256.Sum256(b)
		return s[:]
	case crypto.SHA384:
		s := sha512.Sum384(b)
		return s[:]
	case crypto.SHA512:
		s := sha512.Sum512(b)
		return s[:]
	}
	return nil
}

// IssuerKey is what the certificates of an issuer are looked up by: the
// hashes of its name and key as one map key.
func IssuerKey(h crypto.Hash, nameHash, keyHash []byte) string {
	return string(append(append([]byte{byte(h), byte(len(nameHash))}, nameHash...), keyHash...))
}

// Key returns the certificate's IssuerKey.
func (c CertID) Key() string { return IssuerKey(c.Hash, c.NameHash, c.KeyHash) }

// IssuerKeys returns the IssuerKey of a CA for every hash algorithm. The
// key's hash is over the key itself, without its algorithm.
func IssuerKeys(ca *x509.Certificate) ([]string, error) {
	key, err := keyBits(ca.RawSubjectPublicKeyInfo)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, h := range Hashes {
		out = append(out, IssuerKey(h, sum(h, ca.RawSubject), sum(h, key)))
	}
	return out, nil
}

func keyBits(spki []byte) ([]byte, error) {
	var k struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	if _, err := asn1.Unmarshal(spki, &k); err != nil {
		return nil, err
	}
	return k.Key.RightAlign(), nil
}

// Status of a certificate.
type Status int

const (
	Good Status = iota
	Revoked
	Unknown
)

// Answer is the status of one certificate.
type Answer struct {
	Cert    CertID
	Status  Status
	Revoked time.Time
	Reason  int // CRL reason code; 0 (unspecified) is left out
	// Extended marks the answer "revoked" for a certificate the CA never
	// issued (RFC 6960, 2.2); the response then says so.
	Extended bool
}

// Response is what Sign signs.
type Response struct {
	Answers    []Answer
	Produced   time.Time
	ThisUpdate time.Time
	NextUpdate time.Time
	Nonce      []byte            // Request.Nonce, nil = none
	Responder  *x509.Certificate // goes into the response; names the signer by its key
	Key        crypto.Signer
	Hash       string // signature hash choice (package pki)
}

func generalized(t time.Time) asn1.RawValue {
	return asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagGeneralizedTime, Bytes: []byte(t.UTC().Format("20060102150405Z"))}
}

func explicit(tag int, der []byte) asn1.RawValue {
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: tag, IsCompound: true, Bytes: der}
}

type singleResponse struct {
	Cert       asn1.RawValue
	Status     asn1.RawValue
	ThisUpdate asn1.RawValue
	NextUpdate asn1.RawValue
}

func (a Answer) status() (asn1.RawValue, error) {
	switch a.Status {
	case Good:
		return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0}, nil
	case Unknown:
		return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2}, nil
	}
	b, err := asn1.Marshal(generalized(a.Revoked))
	if err != nil {
		return asn1.RawValue{}, err
	}
	if a.Reason != 0 {
		r, err := asn1.Marshal(asn1.Enumerated(a.Reason))
		if err != nil {
			return asn1.RawValue{}, err
		}
		if r, err = asn1.Marshal(explicit(0, r)); err != nil {
			return asn1.RawValue{}, err
		}
		b = append(b, r...)
	}
	return explicit(1, b), nil
}

// Sign returns the DER OCSPResponse.
func Sign(r Response) ([]byte, error) {
	if len(r.Answers) == 0 || r.Responder == nil {
		return nil, errors.New("ocsp: nothing to answer")
	}
	if ok, err := pki.MatchesPublic(r.Key, r.Responder.RawSubjectPublicKeyInfo); err != nil || !ok {
		return nil, errors.New("ocsp: the key does not belong to the responder's certificate")
	}
	key, err := keyBits(r.Responder.RawSubjectPublicKeyInfo)
	if err != nil {
		return nil, err
	}
	keyHash, err := asn1.Marshal(sum(crypto.SHA1, key)) // SHA-1 by definition (RFC 6960, 4.2.1)
	if err != nil {
		return nil, err
	}
	var singles []singleResponse
	var exts []pkix.Extension
	extended := false
	for _, a := range r.Answers {
		st, err := a.status()
		if err != nil {
			return nil, err
		}
		next, err := asn1.Marshal(generalized(r.NextUpdate))
		if err != nil {
			return nil, err
		}
		singles = append(singles, singleResponse{asn1.RawValue{FullBytes: a.Cert.Raw}, st, generalized(r.ThisUpdate), explicit(0, next)})
		extended = extended || a.Extended
	}
	if r.Nonce != nil {
		exts = append(exts, pkix.Extension{Id: oidNonce, Value: r.Nonce})
	}
	if extended {
		exts = append(exts, pkix.Extension{Id: oidExtendedRevok, Value: asn1.NullBytes})
	}
	tbs, err := asn1.Marshal(struct {
		Responder  asn1.RawValue
		Produced   asn1.RawValue
		Responses  []singleResponse
		Extensions []pkix.Extension `asn1:"explicit,tag:1,optional,omitempty"`
	}{explicit(2, keyHash), generalized(r.Produced), singles, exts})
	if err != nil {
		return nil, err
	}
	alg, sig, err := pki.SignTBS(tbs, r.Key, r.Hash)
	if err != nil {
		return nil, err
	}
	basic, err := asn1.Marshal(struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
		Certs     []asn1.RawValue `asn1:"explicit,tag:0"`
	}{asn1.RawValue{FullBytes: tbs}, alg, asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)},
		[]asn1.RawValue{{FullBytes: r.Responder.Raw}}})
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(struct {
		Status asn1.Enumerated
		Bytes  struct {
			Type     asn1.ObjectIdentifier
			Response []byte
		} `asn1:"explicit,tag:0"`
	}{Successful, struct {
		Type     asn1.ObjectIdentifier
		Response []byte
	}{oidBasic, basic}})
}

// Error returns the DER OCSPResponse of an error status; it is not signed.
func Error(status int) []byte {
	return []byte{asn1.TagSequence | 0x20, 3, asn1.TagEnum, 1, byte(status)}
}

// NewRequest builds a request for certificates of one issuer, for tests and
// checks.
func NewRequest(h crypto.Hash, ca *x509.Certificate, nonce []byte, serials ...*big.Int) ([]byte, error) {
	oids := map[crypto.Hash]asn1.ObjectIdentifier{crypto.SHA1: oidSHA1, crypto.SHA256: oidSHA256, crypto.SHA384: oidSHA384, crypto.SHA512: oidSHA512}
	key, err := keyBits(ca.RawSubjectPublicKeyInfo)
	if err != nil {
		return nil, err
	}
	var in ocspRequest
	for _, s := range serials {
		in.TBS.Requests = append(in.TBS.Requests, singleRequest{Cert: certID{
			Algorithm: pkix.AlgorithmIdentifier{Algorithm: oids[h], Parameters: asn1.NullRawValue},
			NameHash:  sum(h, ca.RawSubject), KeyHash: sum(h, key), Serial: s}})
	}
	if nonce != nil {
		v, err := asn1.Marshal(nonce)
		if err != nil {
			return nil, err
		}
		in.TBS.Extensions = []pkix.Extension{{Id: oidNonce, Value: v}}
	}
	return asn1.Marshal(in)
}
