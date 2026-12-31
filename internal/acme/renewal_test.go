package acme

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/db"
)

// TestCertID makes the ID of RFC 9773, 4.1, and finds the certificate by it:
// the serial number's leading zero is part of it.
func TestCertID(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	aki := []byte{0x69, 0x88, 0x5B, 0x6B, 0x87, 0x46, 0x40, 0x41, 0xE1, 0xB3, 0x7B, 0x84, 0x7B, 0xA0, 0xAE, 0x2C, 0xDE, 0x01, 0xC8, 0xD4}
	make := func(aki []byte) []byte {
		tpl := &x509.Certificate{SerialNumber: big.NewInt(0x87654321), NotAfter: time.Now().Add(time.Hour), AuthorityKeyId: aki}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	const id = "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"
	der := make(aki)
	if got := CertID(der); got != id {
		t.Errorf("ID %q, want %q", got, id)
	}
	if got := CertID(make(nil)); got != "" {
		t.Errorf("without a key identifier: %q", got)
	}
	snap := &db.Snapshot{Certs: []*db.Cert{{Serial: "87654321", DER: der, ConnectorID: 3}}}
	if c, err := FindCert(snap, 3, id); c == nil || err != nil {
		t.Errorf("not found: %v", err)
	}
	for _, id := range []string{"aYhba4dGQEHhs3uEe6CuLN4ByNQ.h2VDIQ", "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AACHZUMh", "aYhba4dGQEHhs3uEe6CuLN4ByNU.AIdlQyE"} {
		if c, err := FindCert(snap, 3, id); c != nil || err != nil {
			t.Errorf("%s: %v %v", id, c, err)
		}
	}
	if c, err := FindCert(snap, 4, id); c != nil || err != nil {
		t.Errorf("of another connector: %v %v", c, err)
	}
}
