package pki

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestParseASN1Certificate(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(4711), Subject: pkix.Name{CommonName: "Grüße CA"},
		NotBefore: time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC), NotAfter: time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC),
		IsCA: true, BasicConstraintsValid: true, DNSNames: []string{"example.com"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	tree, err := ParseASN1(der)
	if err != nil {
		t.Fatal(err)
	}
	if tree.Trailing != 0 || tree.Root.Name != "SEQUENCE" || len(tree.Root.Children) != 3 {
		t.Fatalf("root: %+v", tree.Root)
	}
	s := tree.String()
	for _, want := range []string{
		":4711", `:"Grüße CA"`, "(commonName)", "(ecdsa-with-SHA256)", ":2025-01-02 03:04:05 UTC",
		"(Basic Constraints)", `[2] :"example.com"`, "(id-ecPublicKey)", ":TRUE",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
	// the extension values are encapsulated
	found := false
	var walk func(n *ASN1Node)
	walk = func(n *ASN1Node) {
		if n.Encapsulated && n.Name == "OCTET STRING" {
			found = true
		}
		for _, c := range n.Children {
			walk(c)
		}
	}
	walk(tree.Root)
	if !found {
		t.Error("no encapsulated OCTET STRING")
	}
}

func TestParseASN1BER(t *testing.T) {
	// SEQUENCE (indefinite) { constructed OCTET STRING (indefinite) { 04 02 AA BB }, INTEGER -1 } + trailing
	data := []byte{0x30, 0x80, 0x24, 0x80, 0x04, 0x02, 0xaa, 0xbb, 0x00, 0x00, 0x02, 0x01, 0xff, 0x00, 0x00, 0x01}
	tree, err := ParseASN1(data)
	if err != nil {
		t.Fatal(err)
	}
	r := tree.Root
	if !r.Indefinite || len(r.Children) != 2 || !r.Children[0].Indefinite || r.Children[1].Value != "-1" || tree.Trailing != 1 {
		t.Fatalf("%s", tree)
	}
	if r.Children[0].Children[0].Value != "AA:BB" {
		t.Errorf("value %q", r.Children[0].Children[0].Value)
	}
}

func TestParseASN1Malformed(t *testing.T) {
	for _, data := range [][]byte{
		nil, {0x30}, {0x30, 0x05, 0x02, 0x01}, {0x04, 0x80, 0x00, 0x00}, {0x30, 0x84, 0xff, 0xff, 0xff, 0xff},
		{0x1f, 0xff, 0xff, 0xff, 0xff, 0x01, 0x00}, {0x30, 0x03, 0x02, 0x02, 0x01},
	} {
		if _, err := ParseASN1(data); err == nil {
			t.Errorf("% x: no error", data)
		}
	}
	// nested too deeply
	deep := make([]byte, 0, 400)
	for range 200 {
		deep = append(deep, 0x30, 0x80)
	}
	if _, err := ParseASN1(deep); err == nil {
		t.Error("depth bomb: no error")
	}
}

func TestMarkSecrets(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 1024)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	for _, tc := range []struct {
		name    string
		key     any
		secrets int
	}{{"rsa", rsaKey, 6}, {"ec", ecKey, 1}, {"ed25519", edKey, 1}} {
		der, err := x509.MarshalPKCS8PrivateKey(tc.key)
		if err != nil {
			t.Fatal(err)
		}
		tree, err := ParseASN1(der)
		if err != nil {
			t.Fatal(err)
		}
		MarkSecrets(tree.Root, "PKCS#8")
		n := 0
		var walk func(x *ASN1Node)
		walk = func(x *ASN1Node) {
			if x.Secret {
				n++
			}
			for _, c := range x.Children {
				walk(c)
			}
		}
		walk(tree.Root)
		if n != tc.secrets {
			t.Errorf("%s: %d secrets, want %d\n%s", tc.name, n, tc.secrets, tree)
		}
		if strings.Contains(tree.String(), "<secret>") == false {
			t.Errorf("%s: secret not masked", tc.name)
		}
	}
}

func FuzzParseASN1(f *testing.F) {
	f.Add([]byte{0x30, 0x80, 0x24, 0x80, 0x04, 0x02, 0xaa, 0xbb, 0x00, 0x00, 0x00, 0x00})
	f.Add([]byte{0x30, 0x06, 0x06, 0x01, 0x2a, 0x04, 0x01, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		if tree, err := ParseASN1(data); err == nil {
			_ = tree.String()
		}
	})
}
