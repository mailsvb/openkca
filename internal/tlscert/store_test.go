package tlscert

import (
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/config"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/store"
	"github.com/mailsvb/openkca/internal/vault"
)

// TestWithOpenKCA makes the certificates in an OpenKCA database, as
// docs/CONFIGURATION.md describes: the cross certificate is a second one
// for the ML-DSA root's key and name, signed by the classic root.
func TestWithOpenKCA(t *testing.T) {
	ctx := t.Context()
	s, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Create(ctx, "o", []byte("password"), vault.Params{MemoryKiB: 64, Time: 1, Threads: 1}); err != nil {
		t.Fatal(err)
	}
	h, err := s.Acquire(ctx, "o")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release()
	kr, err := h.Unlock(ctx, []byte("password"))
	if err != nil {
		t.Fatal(err)
	}
	cert := func(id int64) *db.Cert {
		t.Helper()
		snap, err := h.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range snap.Certs {
			if c.ID == id {
				return c
			}
		}
		t.Fatal("no certificate")
		return nil
	}
	parse := func(der []byte) *x509.Certificate {
		t.Helper()
		x, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	ca := func(name string, newKey *pki.KeySpec, keyID, signer int64) (int64, *entity) {
		t.Helper()
		id, err := h.Issue(ctx, store.IssueParams{Name: name, Subject: []pki.DNAttr{{Name: "CN", Value: name}}, NewKey: newKey, KeyID: keyID,
			SignerID: signer, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0), Hash: pki.HashAuto,
			Ext: pki.ExtSpec{CA: 1, SubKey: true, AuthKey: true, KeyUse: 1<<5 | 1<<6}}, kr)
		if err != nil {
			t.Fatal(err)
		}
		return id, &entity{crt: parse(cert(id).DER)}
	}
	rootID, root := ca("Classic Root", &pki.KeySpec{Type: "EC", Curve: "P-256"}, 0, 0)
	pqID, pqRoot := ca("ML-DSA Root", &pki.KeySpec{Type: "ML-DSA", Param: "ML-DSA-65"}, 0, 0)
	_, cross := ca("ML-DSA Root", nil, cert(pqID).KeyID, rootID)
	server := func(name string, key crypto.Signer, signer int64) *entity {
		t.Helper()
		csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
		if err != nil {
			t.Fatal(err)
		}
		_, der, err := h.IssueCSR(ctx, store.CSRIssue{Name: name, CSR: csr, Subject: []pki.DNAttr{{Name: "CN", Value: name}}, SignerID: signer,
			NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().AddDate(0, 1, 0), Hash: pki.HashAuto,
			Ext: pki.ExtSpec{CA: 2, AuthKey: true, SubAltName: "DNS:localhost"}}, kr)
		if err != nil {
			t.Fatal(err)
		}
		return &entity{parse(der), key}
	}
	web, pq := server("web", ecKey(t), rootID), server("web pq", pqKey(t), pqID)

	f := files{t, t.TempDir()}
	g := config.General{TLSCert: f.p12("web.p12", "pw", web, root), TLSCertPW: "pw", TLSPQCCert: f.p12("pq.p12", "pw", pq, pqRoot), TLSPQCCertPW: "pw"}
	if r := Check(g); !r.Valid() || r.PQC == nil {
		t.Errorf("without the cross certificate: %+v", r)
	}
	g.TLSPQCCA = f.certs("cross.pem", cross)
	if r := Check(g); !r.Valid() || r.PQC != nil {
		t.Fatalf("%+v", r)
	}
	m, err := New(t.TempDir(), g)
	if err != nil {
		t.Fatal(err)
	}
	addr := serve(t, m)
	for _, ca := range []*entity{root, pqRoot} {
		if got, err := get(addr, "localhost", tls.VersionTLS13, ca); err != nil || got != "web pq" {
			t.Errorf("trusts %s: %q %v", ca.crt.Subject, got, err)
		}
	}
}
