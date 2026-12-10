package inspect

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/codec"
)

type pair struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
	der  []byte
}

func newCert(t *testing.T, cn string, parent *pair, ca bool) *pair {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: ca, BasicConstraintsValid: true}
	if ca {
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	}
	issuer, signer := tmpl, crypto.Signer(key)
	if parent != nil {
		issuer, signer = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &pair{key, c, der}
}

func pemOf(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

// probe makes the items of one file.
func probe(t *testing.T, name string, data []byte, seq *int) []*Item {
	t.Helper()
	res := codec.Probe(name, data, codec.ProbeOptions{})
	var out []*Item
	for _, o := range res.Objects {
		*seq++
		out = append(out, FromObject(o, &res, name, name, *seq))
	}
	return out
}

func names(g *Group) []string {
	var out []string
	for _, it := range g.Items {
		out = append(out, it.Kind+":"+it.Obj.Name)
	}
	return out
}

func TestChainOutOfOrder(t *testing.T) {
	root := newCert(t, "Root", nil, true)
	sub := newCert(t, "Sub", root, true)
	leaf := newCert(t, "leaf", sub, false)
	other := newCert(t, "other", nil, false)
	keyDER, _ := x509.MarshalPKCS8PrivateKey(leaf.key)
	seq := 0
	var items []*Item
	items = append(items, probe(t, "root.pem", pemOf("CERTIFICATE", root.der), &seq)...)
	items = append(items, probe(t, "leaf.key", pemOf("PRIVATE KEY", keyDER), &seq)...)
	items = append(items, probe(t, "other.pem", pemOf("CERTIFICATE", other.der), &seq)...)
	items = append(items, probe(t, "leaf.pem", pemOf("CERTIFICATE", leaf.der), &seq)...)
	items = append(items, probe(t, "sub.der", sub.der, &seq)...)
	groups := Build(items)
	if len(groups) != 2 {
		t.Fatalf("%d groups", len(groups))
	}
	got := names(groups[0])
	want := []string{"cert:leaf", "key:leaf", "cert:Sub", "cert:Root"}
	if len(got) != len(want) {
		t.Fatalf("group %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order %v, want %v", got, want)
		}
	}
	if n := names(groups[1]); len(n) != 1 || n[0] != "cert:other" {
		t.Errorf("second group %v", n)
	}
	rel := groups[0].Relations[groups[0].Items[0].ID]
	kinds := map[string]bool{}
	for _, r := range rel {
		kinds[r.Kind] = true
	}
	if !kinds[RelHasKey] || !kinds[RelIssuedBy] {
		t.Errorf("leaf relations %v", rel)
	}
}

func TestKeyRequestCRLAndDuplicates(t *testing.T) {
	ca := newCert(t, "CA", nil, true)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "req"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1),
		ThisUpdate: time.Now(), NextUpdate: time.Now().Add(time.Hour)}, ca.cert, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := x509.MarshalPKIXPublicKey(key.Public())
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	seq := 0
	var items []*Item
	items = append(items, probe(t, "req.csr", pemOf("CERTIFICATE REQUEST", csr), &seq)...)
	items = append(items, probe(t, "pub.pem", pemOf("PUBLIC KEY", pub), &seq)...)
	items = append(items, probe(t, "priv.pem", pemOf("PRIVATE KEY", keyDER), &seq)...)
	items = append(items, probe(t, "ca.crl", pemOf("X509 CRL", crl), &seq)...)
	items = append(items, probe(t, "ca.pem", pemOf("CERTIFICATE", ca.der), &seq)...)
	items = append(items, probe(t, "ca2.pem", pemOf("CERTIFICATE", ca.der), &seq)...)
	groups := Build(items)
	if len(groups) != 2 {
		t.Fatalf("%d groups: %v", len(groups), groups)
	}
	if n := names(groups[0]); len(n) != 3 || n[2] != "req:req" {
		t.Errorf("key group %v", n)
	}
	if n := names(groups[1]); len(n) != 3 || n[2] != "crl:CA" {
		t.Errorf("CA group %v", n)
	}
}

// cross issues a certificate for p's subject and key, signed by issuer.
func cross(t *testing.T, p, issuer *pair) *pair {
	t.Helper()
	tmpl := *p.cert
	tmpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, issuer.cert, p.key.Public(), issuer.key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &pair{p.key, c, der}
}

func TestCrossSignedNoLoop(t *testing.T) {
	a := newCert(t, "A", nil, true)
	b := newCert(t, "B", nil, true)
	seq := 0
	var items []*Item
	for _, p := range []*pair{a, b, cross(t, a, b), cross(t, b, a)} {
		items = append(items, probe(t, p.cert.Subject.CommonName, p.der, &seq)...)
	}
	if g := Build(items); len(g) != 1 || len(g[0].Items) != 4 {
		t.Errorf("%d groups", len(g))
	}
}
