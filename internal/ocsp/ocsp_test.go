package ocsp

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"

	xocsp "golang.org/x/crypto/ocsp"

	"github.com/mailsvb/openkca/internal/pki"
)

// issue makes a certificate with a new key; without an issuer it is a
// self-signed CA, with one an OCSP responder.
func issue(t *testing.T, spec pki.KeySpec, cn string, ca *x509.Certificate, caKey crypto.Signer) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	key, err := pki.GenerateKey(spec)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := pki.MarshalPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	subject, err := pki.BuildName([]pki.DNAttr{{Name: "CN", Value: cn}}, "")
	if err != nil {
		t.Fatal(err)
	}
	cr := pki.CertRequest{Subject: subject, SPKI: spki, Serial: big.NewInt(time.Now().UnixNano()), SignerKey: key,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(0, 1, 0)}
	es := pki.ExtSpec{CA: 1, SubKey: true, KeyUse: 1<<5 | 1<<6}
	ec := pki.ExtContext{SubjectSPKI: spki, Subject: subject, SelfSigned: ca == nil}
	if ca != nil {
		es = pki.ExtSpec{CA: 2, EKU: []string{"OCSPSigning"}, AdvExt: "noCheck = ignored"}
		cr.Issuer, cr.SignerKey = ca, caKey
	}
	if cr.Extensions, err = pki.BuildExtensions(es, ec); err != nil {
		t.Fatal(err)
	}
	der, err := pki.CreateCertificate(cr)
	if err != nil {
		t.Fatal(err)
	}
	c, err := pki.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c, key
}

func TestParseRequest(t *testing.T) {
	ca, _ := issue(t, pki.KeySpec{Type: "EC", Curve: "P-256"}, "CA", nil, nil)
	keys, err := IssuerKeys(ca)
	if err != nil {
		t.Fatal(err)
	}
	for n, h := range Hashes {
		der, err := NewRequest(h, ca, []byte("0123456789abcdef"), big.NewInt(7), big.NewInt(1<<40))
		if err != nil {
			t.Fatal(err)
		}
		r, err := ParseRequest(der)
		if err != nil {
			t.Fatal(h, err)
		}
		if len(r.Certs) != 2 || r.Certs[1].Serial.Int64() != 1<<40 || r.Certs[0].Hash != h || r.Certs[0].Key() != keys[n] || len(r.Nonce) != 18 {
			t.Errorf("%v: %+v", h, r)
		}
	}
	// What x/crypto asks is read the same.
	der, err := xocsp.CreateRequest(&x509.Certificate{SerialNumber: big.NewInt(9)}, ca, &xocsp.RequestOptions{Hash: crypto.SHA256})
	if err != nil {
		t.Fatal(err)
	}
	if r, err := ParseRequest(der); err != nil || r.Certs[0].Key() != keys[1] || r.Certs[0].Serial.Int64() != 9 || r.Nonce != nil {
		t.Errorf("x/crypto's request: %+v %v", r, err)
	}

	many := make([]*big.Int, MaxCerts+1)
	for i := range many {
		many[i] = big.NewInt(int64(i))
	}
	tooMany, _ := NewRequest(crypto.SHA1, ca, nil, many...)
	none, _ := NewRequest(crypto.SHA1, ca, nil)
	longNonce, _ := NewRequest(crypto.SHA1, ca, make([]byte, MaxNonce+1), big.NewInt(1))
	noNonce, _ := NewRequest(crypto.SHA1, ca, []byte{}, big.NewInt(1))
	with := func(e pkix.Extension, single bool) []byte {
		var in ocspRequest
		if _, err := asn1.Unmarshal(der, &in); err != nil {
			t.Fatal(err)
		}
		if single {
			in.TBS.Requests[0].Extensions = []pkix.Extension{e}
		} else {
			in.TBS.Extensions = []pkix.Extension{e}
		}
		b, err := asn1.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	crit := pkix.Extension{Id: asn1.ObjectIdentifier{1, 2, 3}, Critical: true, Value: []byte{5, 0}}
	plain := pkix.Extension{Id: asn1.ObjectIdentifier{1, 2, 3}, Value: []byte{5, 0}}
	for name, b := range map[string][]byte{"empty": nil, "garbage": []byte("hello"), "trailing": append(bytes.Clone(der), 0),
		"cut": der[:len(der)-1], "too many": tooMany, "none": none, "long nonce": longNonce, "empty nonce": noNonce,
		"critical": with(crit, false), "critical single": with(crit, true)} {
		if _, err := ParseRequest(b); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, single := range []bool{false, true} {
		if _, err := ParseRequest(with(plain, single)); err != nil {
			t.Errorf("unknown extension: %v", err)
		}
	}
}

func TestSign(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	for _, spec := range []pki.KeySpec{{Type: "EC", Curve: "P-256"}, {Type: "EC", Curve: "P-384"}, {Type: "RSA", Bits: 2048}} {
		ca, caKey := issue(t, spec, "CA", nil, nil)
		resp, key := issue(t, spec, "responder", ca, caKey)
		sign := func(st Status, reason int, nonce []byte, hash crypto.Hash) *xocsp.Response {
			t.Helper()
			der, _ := NewRequest(hash, ca, nonce, big.NewInt(42))
			in, err := ParseRequest(der)
			if err != nil {
				t.Fatal(err)
			}
			out, err := Sign(Response{Answers: []Answer{{Cert: in.Certs[0], Status: st, Revoked: now.Add(-time.Hour), Reason: reason}},
				Produced: now, ThisUpdate: now, NextUpdate: now.Add(time.Hour), Nonce: in.Nonce, Responder: resp, Key: key, Hash: pki.HashAuto})
			if err != nil {
				t.Fatal(err)
			}
			r, err := xocsp.ParseResponseForCert(out, &x509.Certificate{SerialNumber: big.NewInt(42)}, ca)
			if err != nil {
				t.Fatalf("%+v: %v", spec, err)
			}
			if !r.ThisUpdate.Equal(now) || !r.NextUpdate.Equal(now.Add(time.Hour)) || r.SerialNumber.Int64() != 42 || r.IssuerHash != hash {
				t.Errorf("response %+v", r)
			}
			return r
		}
		if r := sign(Good, 0, nil, crypto.SHA1); r.Status != xocsp.Good {
			t.Error("good:", r.Status)
		}
		if r := sign(Unknown, 0, []byte("nonce"), crypto.SHA256); r.Status != xocsp.Unknown {
			t.Error("unknown:", r.Status)
		}
		if r := sign(Revoked, 1, nil, crypto.SHA256); r.Status != xocsp.Revoked || r.RevocationReason != 1 || !r.RevokedAt.Equal(now.Add(-time.Hour)) {
			t.Errorf("revoked: %+v", r)
		}
		if r := sign(Revoked, 0, nil, crypto.SHA1); r.Status != xocsp.Revoked || r.RevocationReason != 0 {
			t.Errorf("revoked without a reason: %+v", r)
		}
		if _, err := Sign(Response{Answers: []Answer{{}}, Responder: resp, Key: caKey}); err == nil {
			t.Error("signed with a foreign key")
		}
	}
}

func TestError(t *testing.T) {
	_, err := xocsp.ParseResponse(Error(TryLater), nil)
	var e xocsp.ResponseError
	if !errors.As(err, &e) || e.Status != xocsp.TryLater {
		t.Fatal(err)
	}
}

func FuzzParseRequest(f *testing.F) {
	f.Add([]byte{0x30, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		if r, err := ParseRequest(b); err == nil && len(r.Certs) == 0 {
			t.Fatal("no certificate")
		}
	})
}
