package store

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
)

// ocspDB returns a database with a root and a leaf in a store whose
// publication server runs.
func ocspDB(t *testing.T, keys ...pki.KeySpec) (h *Handle, rootID, leafID int64) {
	t.Helper()
	ctx := context.Background()
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.OCSP, s.BaseURLs = true, []string{"http://ca.example", "http://ca.lan:8080/pki"}
	if err := s.Create(ctx, "o", testPassword, testKDF); err != nil {
		t.Fatal(err)
	}
	h, _ = load(t, s, "o")
	p := params("Root", 0)
	if len(keys) > 0 {
		p.NewKey = &keys[0]
	}
	if rootID, err = h.Issue(ctx, p, krOf(t, h)); err != nil {
		t.Fatal(err)
	}
	return h, rootID, issueLeaf(t, h, rootID)
}

func issueLeaf(t *testing.T, h *Handle, ca int64) int64 {
	t.Helper()
	p := params("leaf", ca)
	p.Ext = pki.ExtSpec{CA: 2, AuthKey: true, PubCDP: true, PubOCSP: true}
	id, err := h.Issue(context.Background(), p, krOf(t, h))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func certOf(t *testing.T, h *Handle, id int64) *db.Cert {
	t.Helper()
	c := findCert(mustSnap(t, h), id)
	if c == nil {
		t.Fatalf("no certificate %d", id)
	}
	return c
}

func TestOCSPResponderCertificate(t *testing.T) {
	ctx := context.Background()
	for _, spec := range []pki.KeySpec{{Type: "EC", Curve: "P-256"}, {Type: "RSA", Bits: 2048}, {Type: "Ed25519"}, {Type: "ML-DSA", Param: "ML-DSA-65"}} {
		h, rootID, leafID := ocspDB(t, spec)
		kr := krOf(t, h)
		if st := OCSPStatusOf(mustSnap(t, h), certOf(t, h, rootID), time.Now()); st != OCSPPending || !st.Answers() {
			t.Fatalf("%s: status before: %s", spec.Type, st)
		}
		certs := len(mustSnap(t, h).Certs)
		if ids, err := h.RenewOCSPResponders(ctx, kr, time.Now()); err != nil || len(ids) != 1 || ids[0] != rootID {
			t.Fatalf("%s: issued %v %v", spec.Type, ids, err)
		}
		snap := mustSnap(t, h)
		root := certOf(t, h, rootID)
		if st := OCSPStatusOf(snap, root, time.Now()); st != OCSPReady {
			t.Fatalf("status %s", st)
		}
		if len(snap.Certs) != certs {
			t.Error("the responder's certificate is among the certificates")
		}
		x, err := h.OCSPIndex(ctx, kr, nil, time.Now())
		if err != nil || len(x.Issuers()) != 1 {
			t.Fatal(x, err)
		}
		r := x.Issuers()[0].Responder
		ca, _ := pki.ParseCertificate(root.DER)
		if err := pki.CheckCertSignature(ca, r); err != nil {
			t.Error(err)
		}
		if ok, err := pki.MatchesPublic(x.Issuers()[0].Key, r.RawSubjectPublicKeyInfo); !ok {
			t.Error("key does not fit", err)
		}
		if r.IsCA || r.KeyUsage != x509.KeyUsageDigitalSignature || len(r.ExtKeyUsage) != 1 || r.ExtKeyUsage[0] != x509.ExtKeyUsageOCSPSigning ||
			r.Subject.CommonName != "Root OCSP responder" || !bytes.Equal(r.AuthorityKeyId, ca.SubjectKeyId) {
			t.Errorf("responder %+v", r)
		}
		noCheck := false
		for _, e := range r.Extensions {
			noCheck = noCheck || e.Id.String() == "1.3.6.1.5.5.7.48.1.5" && bytes.Equal(e.Value, []byte{5, 0})
		}
		if !noCheck {
			t.Error("no id-pkix-ocsp-nocheck")
		}
		if d := time.Until(r.NotAfter); d < 29*24*time.Hour || d > 30*24*time.Hour {
			t.Errorf("valid for %s", d)
		}
		if spec.Type != "EC" {
			continue
		}

		// The leaf names both addresses.
		leaf, _ := pki.ParseCertificate(certOf(t, h, leafID).DER)
		if got := strings.Join(leaf.OCSPServer, " "); got != "http://ca.example/ocsp http://ca.lan:8080/pki/ocsp" {
			t.Errorf("OCSP URLs %s", got)
		}

		// Not due again before half its time.
		for days, want := range map[int]int{1: 0, 14: 0, 16: 1} {
			if ids, err := h.RenewOCSPResponders(ctx, kr, time.Now().AddDate(0, 0, days)); err != nil || len(ids) != want {
				t.Errorf("after %d days: %v %v", days, ids, err)
			}
			if days == 16 {
				if n := len(mustSnap(t, h).Responders); n != 1 {
					t.Errorf("%d responders", n)
				}
			}
			if want == 1 {
				break
			}
		}
	}
}

func TestOCSPIndex(t *testing.T) {
	ctx := context.Background()
	h, rootID, leafID := ocspDB(t)
	kr := krOf(t, h)
	if x, err := h.OCSPIndex(ctx, kr, nil, time.Now()); err != nil || len(x.Issuers()) != 0 {
		t.Fatal("index without a responder", err)
	}
	if _, err := h.RenewOCSPResponders(ctx, kr, time.Now()); err != nil {
		t.Fatal(err)
	}
	var x *OCSPIndex
	status := func(serial string) (bool, *db.Revocation) {
		t.Helper()
		var err error
		if x, err = h.OCSPIndex(ctx, kr, x, time.Now()); err != nil || len(x.Issuers()) != 1 {
			t.Fatal(x, err)
		}
		return x.Issuers()[0].Status(serial)
	}
	leaf := certOf(t, h, leafID)
	if ok, rev := status(leaf.Serial); !ok || rev != nil {
		t.Fatal("a good certificate")
	}
	if ok, _ := status("1234"); ok {
		t.Fatal("an unknown one")
	}
	prev := x
	if status(leaf.Serial); x != prev {
		t.Error("the index was made again without a change")
	}
	key := x.Issuers()[0].Key

	if err := h.Revoke(ctx, leafID, Revocation{Reason: 1}); err != nil {
		t.Fatal(err)
	}
	if _, rev := status(leaf.Serial); rev == nil || rev.ReasonBit != 1 {
		t.Fatalf("revoked: %+v", rev)
	}
	if x.Issuers()[0].Key != key {
		t.Error("the responder's key was opened again")
	}
	// In the trash and purged, it stays revoked.
	if err := h.Delete(ctx, leafID); err != nil {
		t.Fatal(err)
	}
	if _, rev := status(leaf.Serial); rev == nil {
		t.Error("revoked certificate in the trash")
	}
	if _, err := h.Purge(ctx, []int64{leafID}); err != nil {
		t.Fatal(err)
	}
	if _, rev := status(leaf.Serial); rev == nil {
		t.Error("revoked certificate that was purged")
	}
	// A good one in the trash is still good.
	id2 := issueLeaf(t, h, rootID)
	leaf2 := certOf(t, h, id2)
	if err := h.Delete(ctx, id2); err != nil {
		t.Fatal(err)
	}
	if ok, rev := status(leaf2.Serial); !ok || rev != nil {
		t.Error("good certificate in the trash")
	}

	// Renewed CA: the responder goes on answering for old and new ones.
	newRoot, err := h.Renew(ctx, rootID, RenewOptions{NotBefore: time.Now(), NotAfter: time.Now().AddDate(3, 0, 0)}, kr, nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf3 := certOf(t, h, issueLeaf(t, h, newRoot))
	for _, s := range []string{leaf2.Serial, leaf3.Serial} {
		if ok, rev := status(s); !ok || rev != nil {
			t.Error("renewed CA: ", s)
		}
	}
	if _, rev := status(leaf.Serial); rev == nil {
		t.Error("renewed CA: the revocation is gone")
	}
	if err := h.Delete(ctx, rootID); err != nil {
		t.Fatal(err)
	}
	if ok, _ := status(leaf2.Serial); !ok {
		t.Error("the old CA in the trash: its certificate is unknown")
	}

	// A new data key opens the responder's key.
	nk, err := h.ReplaceDataKey(ctx, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if y, err := h.OCSPIndex(ctx, nk, nil, time.Now()); err != nil || len(y.Issuers()) != 1 {
		t.Fatal("after replacing the data key:", err)
	}

	// Off, and a CA that expired.
	if err := h.SetOCSPMode(ctx, newRoot, "nonsense"); err == nil {
		t.Error("unknown mode accepted")
	}
	if y, _ := h.OCSPIndex(ctx, nk, nil, time.Now().AddDate(4, 0, 0)); len(y.Issuers()) != 0 {
		t.Error("answers for an expired CA")
	}
	if err := h.SetOCSPMode(ctx, newRoot, db.OCSPOff); err != nil {
		t.Fatal(err)
	}
	if y, _ := h.OCSPIndex(ctx, nk, nil, time.Now()); len(y.Issuers()) != 0 || OCSPStatusOf(mustSnap(t, h), certOf(t, h, newRoot), time.Now()) != OCSPOff {
		t.Error("answers though switched off")
	}
	// Purging the CA takes the responder along.
	if err := h.Delete(ctx, newRoot); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Purge(ctx, []int64{newRoot}); err != nil {
		t.Fatal(err)
	}
	if rs, err := h.DB.OCSPResponders(ctx); err != nil || len(rs) != 0 {
		t.Errorf("responders of a purged CA: %v %v", rs, err)
	}
	if rep, err := h.VerifyAudit(ctx); err != nil || !rep.OK() {
		t.Errorf("audit log %+v %v", rep, err)
	}
}

// TestOCSPIndexExtended: certificates a connector issues are added to the
// index, which then knows the same as one made from scratch; a revocation
// makes a new one.
func TestOCSPIndexExtended(t *testing.T) {
	ctx := context.Background()
	h, rootID, leafID := ocspDB(t)
	kr := krOf(t, h)
	other, err := h.Issue(ctx, params("Other", 0), kr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.RenewOCSPResponders(ctx, kr, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := h.SetOCSPMode(ctx, other, db.OCSPOff); err != nil {
		t.Fatal(err)
	}
	x, err := h.OCSPIndex(ctx, kr, nil, time.Now())
	if err != nil || len(x.Issuers()) != 1 {
		t.Fatal(x, err)
	}
	next := func() *OCSPIndex {
		t.Helper()
		n, err := h.OCSPIndex(ctx, kr, x, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		fresh, err := h.OCSPIndex(ctx, kr, nil, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		a, b := n.Issuers()[0], fresh.Issuers()[0]
		if !maps.Equal(a.issued, b.issued) || len(a.revoked) != len(b.revoked) {
			t.Errorf("%d certificates and %d revocations, want %d and %d", len(a.issued), len(a.revoked), len(b.issued), len(b.revoked))
		}
		return n
	}
	var id int64
	for range 3 {
		if id, _, err = h.IssueCSR(ctx, csrIssue(t, rootID, 0), kr); err != nil {
			t.Fatal(err)
		}
		if next() != x {
			t.Error("the index was made again for a new certificate")
		}
	}
	if _, _, err := h.IssueCSR(ctx, csrIssue(t, other, 0), kr); err != nil {
		t.Fatal(err)
	}
	if next() != x {
		t.Error("the index was made again for the certificate of a CA without OCSP")
	}
	serial := certOf(t, h, id).Serial
	if ok, rev := x.Issuers()[0].Status(serial); !ok || rev != nil {
		t.Error("a new certificate is not good")
	}
	for _, id := range []int64{id, leafID} {
		if err := h.Revoke(ctx, id, Revocation{Reason: 1}); err != nil {
			t.Fatal(err)
		}
		n := next()
		if n == x {
			t.Error("the index does not follow a revocation")
		}
		x = n
		if _, rev := x.Issuers()[0].Status(certOf(t, h, id).Serial); rev == nil {
			t.Error("a revoked certificate is good")
		}
	}
	// Time alone ends an index as well.
	if x.extend(mustSnap(t, h), x.until) {
		t.Error("the index outlives a responder or CA")
	}
}

// TestOCSPOwnPassword: a CA whose key has its own password gets its
// responder by hand; after that the key stays locked.
func TestOCSPOwnPassword(t *testing.T) {
	ctx := context.Background()
	h, rootID, leafID := ocspDB(t)
	kr := krOf(t, h)
	root := certOf(t, h, rootID)
	own := []byte("own password")
	if err := h.SetKeyPassword(ctx, root.KeyID, kr, nil, own); err != nil {
		t.Fatal(err)
	}
	if st := OCSPStatusOf(mustSnap(t, h), root, time.Now()); st != OCSPOwnPass || st.Answers() {
		t.Fatalf("status %s", st)
	}
	if ids, err := h.RenewOCSPResponders(ctx, kr, time.Now()); err != nil || len(ids) != 0 {
		t.Fatalf("issued without the password: %v %v", ids, err)
	}
	if err := h.IssueOCSPResponder(ctx, rootID, OCSPManualResponderDays, kr, nil); !errors.Is(err, ErrNeedKeyPassword) {
		t.Fatalf("no password: %v", err)
	}
	if err := h.IssueOCSPResponder(ctx, rootID, OCSPManualResponderDays, kr, KeyPasswords{root.KeyID: []byte("wrong")}); err == nil {
		t.Fatal("issued with a wrong password")
	}
	if due := OCSPResponderDue(mustSnap(t, h), time.Now()); len(due) != 0 {
		t.Error("due without ever having had one")
	}
	if err := h.IssueOCSPResponder(ctx, rootID, 100, kr, KeyPasswords{root.KeyID: own}); err != nil {
		t.Fatal(err)
	}
	x, err := h.OCSPIndex(ctx, kr, nil, time.Now())
	if err != nil || len(x.Issuers()) != 1 {
		t.Fatal(err)
	}
	if ok, _ := x.Issuers()[0].Status(certOf(t, h, leafID).Serial); !ok {
		t.Error("leaf unknown")
	}
	for days, want := range map[int]int{10: 0, 70: 0, 85: 1, 120: 1} {
		if due := OCSPResponderDue(mustSnap(t, h), time.Now().AddDate(0, 0, days)); len(due) != want {
			t.Errorf("after %d days: %d due", days, len(due))
		}
	}
	if e := newest(t, h, "ocsp.responder"); e == nil || e.Failed() || e.ItemID != rootID || e.Data["serial"] == nil {
		t.Errorf("audit log %+v", e)
	}
	if e := newest(t, h, "key.unlock_failed"); e == nil {
		t.Error("the wrong password is not in the audit log")
	}
}

// TestOCSPRenewURL: renewing with the box checked replaces OpenKCA's OCSP
// addresses below earlier base URLs and leaves another server's alone.
func TestOCSPRenewURL(t *testing.T) {
	ctx := context.Background()
	h, rootID, leafID := ocspDB(t)
	p := params("plain", rootID)
	p.Ext = pki.ExtSpec{CA: 2, AuthInfAcc: "OCSP;URI:http://other.example/ocsp"}
	plain, err := h.Issue(ctx, p, krOf(t, h))
	if err != nil {
		t.Fatal(err)
	}
	h.store.BaseURLs = []string{"http://new.example"}
	for id, want := range map[int64]string{leafID: "http://new.example/ocsp", plain: "http://new.example/ocsp http://other.example/ocsp"} {
		n, err := h.Renew(ctx, id, RenewOptions{NotBefore: time.Now(), NotAfter: time.Now().AddDate(1, 0, 0), PubOCSP: true}, krOf(t, h), nil)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := pki.ParseCertificate(certOf(t, h, n).DER)
		if got := strings.Join(c.OCSPServer, " "); got != want {
			t.Errorf("OCSP URLs %q, want %q", got, want)
		}
	}
}
