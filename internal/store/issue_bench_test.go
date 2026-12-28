package store

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/vault"
)

// BenchmarkIssueCSR measures a connector's enrollment in a database that
// already holds many certificates of the same CA.
func BenchmarkIssueCSR(b *testing.B) {
	for _, stored := range []int{10, 1000, 4000, 50000} {
		b.Run(fmt.Sprintf("stored=%d", stored), func(b *testing.B) {
			ctx := context.Background()
			h, kr, p := benchDB(b, stored)
			for b.Loop() {
				if _, _, err := h.IssueCSR(ctx, p, kr); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkOCSPUpdate measures what the background work does for OCSP after
// an enrollment.
func BenchmarkOCSPUpdate(b *testing.B) {
	for _, stored := range []int{1000, 50000} {
		b.Run(fmt.Sprintf("stored=%d", stored), func(b *testing.B) {
			ctx := context.Background()
			h, kr, p := benchDB(b, stored)
			h.store.OCSP, h.store.BaseURLs = true, []string{"http://ca.example"}
			if err := h.SetOCSPMode(ctx, p.SignerID, db.OCSPUnknown); err != nil {
				b.Fatal(err)
			}
			if _, err := h.RenewOCSPResponders(ctx, kr, time.Now()); err != nil {
				b.Fatal(err)
			}
			x, err := h.OCSPIndex(ctx, kr, nil, time.Now())
			if err != nil || len(x.Issuers()) != 1 {
				b.Fatal(x, err)
			}
			for b.Loop() {
				b.StopTimer()
				if _, _, err := h.IssueCSR(ctx, p, kr); err != nil {
					b.Fatal(err)
				}
				b.StartTimer()
				if x, err = h.OCSPIndex(ctx, kr, x, time.Now()); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// benchDB returns an open database whose CA has issued n certificates, and
// what a connector issues from it.
func benchDB(b *testing.B, n int) (*Handle, *vault.Keyring, CSRIssue) {
	b.Helper()
	ctx := context.Background()
	s, err := New(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	if err := s.Create(ctx, "bench", testPassword, vault.Default); err != nil {
		b.Fatal(err)
	}
	h, err := s.Acquire(ctx, "bench")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(h.Release)
	kr, err := h.Unlock(ctx, testPassword)
	if err != nil {
		b.Fatal(err)
	}
	rootID, err := h.Issue(ctx, params("Root", 0), kr)
	if err != nil {
		b.Fatal(err)
	}
	key, err := pki.GenerateKey(pki.KeySpec{Type: "EC", Curve: "P-256"})
	if err != nil {
		b.Fatal(err)
	}
	csr, err := pki.CreateRequest(pki.EmptyName, nil, key, "sha256")
	if err != nil {
		b.Fatal(err)
	}
	fillCerts(b, h, kr, rootID, key, n)
	now := time.Now()
	return h, kr, CSRIssue{Name: "device", CSR: csr, Subject: []pki.DNAttr{{Name: "CN", Value: "device.internal"}},
		Ext:      pki.ExtSpec{CA: 2, SubKey: true, AuthKey: true, KeyUse: 1, EKU: []string{"clientAuth"}, SubAltName: "DNS:device.internal"},
		SignerID: rootID, NotBefore: now, NotAfter: now.AddDate(0, 1, 0)}
}

// fillCerts stores n certificates signed by the CA caID in one
// transaction, much faster than issuing them one by one.
func fillCerts(b testing.TB, h *Handle, kr *vault.Keyring, caID int64, key crypto.Signer, n int) {
	b.Helper()
	ctx := context.Background()
	snap, err := h.Snapshot(ctx)
	if err != nil {
		b.Fatal(err)
	}
	ca := findCert(snap, caID)
	cc, err := pki.ParseCertificate(ca.DER)
	if err != nil {
		b.Fatal(err)
	}
	sk, err := h.DB.StoredPrivateKey(ctx, ca.KeyID)
	if err != nil {
		b.Fatal(err)
	}
	der, err := kr.Open(sk.Blob, sk.Public)
	if err != nil {
		b.Fatal(err)
	}
	caKey, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		b.Fatal(err)
	}
	err = h.DB.Write(ctx, func(tx *db.Tx) error {
		for i := range n {
			name := fmt.Sprintf("d%d.internal", i)
			der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(int64(i) + 1000),
				Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, NotBefore: time.Now(), NotAfter: time.Now().AddDate(0, 1, 0),
				KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, cc, key.Public(), caKey)
			if err != nil {
				return err
			}
			if _, err := tx.InsertCert(ctx, db.NewCert{Name: name, Source: db.SourceGenerated, DER: der}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		b.Fatal(err)
	}
	h.changed(ctx)
}
