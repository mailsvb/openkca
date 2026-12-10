package codec

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/pkcs12"
	"github.com/mailsvb/openkca/internal/pki"
)

func TestProbeSource(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "src"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	cert, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	pk8, _ := x509.MarshalPKCS8PrivateKey(key)
	sec1, _ := x509.MarshalECPrivateKey(key)
	enc, err := pki.EncryptPKCS8(pk8, []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	p12, err := pkcs12.Encode(pkcs12.Bag{DER: pk8, FriendlyName: "fn"}, []pkcs12.Bag{{DER: cert}}, "pw", pkcs12.AES256)
	if err != nil {
		t.Fatal(err)
	}
	pemOf := func(typ string, b []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b}) }
	for _, tc := range []struct {
		name, file     string
		data           []byte
		enc, format    string
		encryption     string // a part of it
		container, raw bool
	}{
		{"pem cert", "c.pem", pemOf("CERTIFICATE", cert), "PEM", "X.509", "", false, true},
		{"der cert", "c.der", cert, "DER", "X.509", "", false, true},
		{"pkcs8", "k.pem", pemOf("PRIVATE KEY", pk8), "PEM", "PKCS#8", "", false, true},
		{"sec1", "k.der", sec1, "DER", "SEC1", "", false, true},
		{"encrypted", "k.p8", pemOf("ENCRYPTED PRIVATE KEY", enc), "PEM", "encrypted PKCS#8", "PBES2 · PBKDF2 hmacWithSHA256", false, true},
		{"pkcs12", "b.p12", p12, "DER", "PKCS#8", "", true, true},
	} {
		res := Probe(tc.file, tc.data, ProbeOptions{Password: []byte("pw")})
		if len(res.Objects) == 0 {
			t.Fatalf("%s: nothing found: %v", tc.name, res.Unrecognized)
		}
		var o *Object
		for i := range res.Objects {
			if res.Objects[i].Source.Format == tc.format {
				o = &res.Objects[i]
			}
		}
		if o == nil {
			t.Fatalf("%s: no %s in %+v", tc.name, tc.format, res.Objects)
		}
		s := o.Source
		if s.Encoding != tc.enc || !strings.Contains(s.Encryption, tc.encryption) || (s.Container > 0) != tc.container || (s.Raw != nil) != tc.raw {
			t.Errorf("%s: %+v", tc.name, s)
		}
		if tc.container {
			if len(res.Containers) != 1 || res.Containers[s.Container-1].Kind != "PKCS#12" || s.FriendlyName != "fn" || len(s.LocalKeyID) == 0 {
				t.Errorf("%s: container %+v, source %+v", tc.name, res.Containers, s)
			}
		}
	}
}

func TestProbeParams(t *testing.T) {
	p := new(big.Int).Lsh(big.NewInt(1), 1023)
	p.Add(p, big.NewInt(1155))
	dh, _ := asn1.Marshal(struct{ P, G *big.Int }{p, big.NewInt(2)})
	ec, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7})
	for _, tc := range []struct {
		name string
		data []byte
		kind string
		bits int
	}{
		{"dh.pem", pem.EncodeToMemory(&pem.Block{Type: "DH PARAMETERS", Bytes: dh}), "DH", 1024},
		{"dh.der", dh, "DH", 1024},
		{"ec.pem", pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: ec}), "EC", 0},
		{"ec.der", ec, "EC", 0},
	} {
		res := Probe(tc.name, tc.data, ProbeOptions{})
		if len(res.Objects) != 0 || len(res.Params) != 1 || len(res.Unrecognized) != 0 {
			t.Fatalf("%s: %+v", tc.name, res)
		}
		x := res.Params[0]
		if x.Kind != tc.kind || x.Bits != tc.bits || (tc.kind == "EC" && !strings.Contains(x.Curve, "P-256")) {
			t.Errorf("%s: %+v", tc.name, x)
		}
	}
}
