package store

import (
	"context"
	"crypto/x509"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/vault"
)

func TestCAOperations(t *testing.T) {
	s := copyFixtures(t)
	ctx := context.Background()
	pw := testPassword
	if err := s.Create(ctx, "ca", pw, vault.Default); err != nil {
		t.Fatal(err)
	}
	h, _ := load(t, s, "ca")
	rootID, _ := h.Issue(ctx, params("Root", 0), krOf(t, h))
	subP := params("Sub", rootID)
	subID, _ := h.Issue(ctx, subP, krOf(t, h))
	leafP := params("leaf", subID)
	leafP.Ext = pki.ExtSpec{CA: 2, AuthKey: true}
	leafID, err := h.Issue(ctx, leafP, krOf(t, h))
	if err != nil {
		t.Fatal(err)
	}
	leaf2ID, _ := h.Issue(ctx, leafP, krOf(t, h))
	leaf3ID, _ := h.Issue(ctx, leafP, krOf(t, h))

	// Revoke, unrevoke, revoke again
	inval := time.Now().Add(-48 * time.Hour).Truncate(time.Second)
	if err := h.Revoke(ctx, leafID, Revocation{Reason: 1, InvalDate: inval}); err != nil {
		t.Fatal(err)
	}
	if err := h.Revoke(ctx, leaf2ID, Revocation{Reason: 4}); err != nil {
		t.Fatal(err)
	}
	if err := h.Unrevoke(ctx, leaf2ID); err != nil {
		t.Fatal(err)
	}
	if err := h.Revoke(ctx, rootID, Revocation{}); err == nil {
		t.Fatal("a self-signed certificate was revoked")
	}
	// A serial that is not in the database is refused.
	if err := h.SetRevocation(ctx, subID, "0x0A:BC", Revocation{Reason: 5}); !errors.Is(err, db.ErrUnknownCert) {
		t.Fatalf("unknown serial: %v", err)
	}
	// A known serial entered by hand (lower case with colons), then edited
	snap, _ := h.Snapshot(ctx)
	leaf2Serial := findCert(snap, leaf3ID).Serial
	var colons []string
	for i := 0; i < len(leaf2Serial); i += 2 {
		colons = append(colons, strings.ToLower(leaf2Serial[i:min(i+2, len(leaf2Serial))]))
	}
	if err := h.SetRevocation(ctx, subID, strings.Join(colons, ":"), Revocation{Reason: 5}); err != nil {
		t.Fatal(err)
	}
	snap, _ = h.Snapshot(ctx)
	var date time.Time
	for _, r := range snap.Revocations {
		if r.Serial == leaf2Serial {
			date = r.Date
		}
	}
	time.Sleep(1100 * time.Millisecond)
	if err := h.SetRevocation(ctx, subID, leaf2Serial, Revocation{Reason: 3}); err != nil {
		t.Fatal(err)
	}
	snap, _ = h.Snapshot(ctx)
	if len(snap.Revocations) != 2 {
		t.Fatalf("revocations %+v", snap.Revocations)
	}
	for _, r := range snap.Revocations {
		if r.Serial == leaf2Serial && (r.ReasonBit != 3 || !r.Date.Equal(date)) {
			t.Fatalf("edit changed date or kept reason: %+v", r)
		}
		if !r.CertKnown || r.Expires.IsZero() || !r.OnCRL(time.Now()) {
			t.Fatalf("expiry not recorded: %+v", r)
		}
	}

	// CRL with defaults
	sub := findCert(snap, subID)
	opts := DefaultCRLOptions(snap, sub)
	if opts.Number != 1 || opts.NextUpdate.Sub(opts.ThisUpdate) != 7*24*time.Hour {
		t.Fatalf("defaults %+v", opts)
	}
	crlID, err := h.GenerateCRL(ctx, subID, opts, krOf(t, h), nil)
	if err != nil {
		t.Fatal(err)
	}
	snap, _ = h.Snapshot(ctx)
	sub = findCert(snap, subID)
	var crlDER []byte
	for _, c := range snap.CRLs {
		if c.ID == crlID {
			crlDER = c.DER
			if c.IssuerID != subID || c.Num != 1 {
				t.Fatalf("crl row %+v", c)
			}
		}
	}
	l, err := x509.ParseRevocationList(crlDER)
	if err != nil {
		t.Fatal(err)
	}
	sc, _ := x509.ParseCertificate(sub.DER)
	if l.CheckSignatureFrom(sc) != nil || len(l.RevokedCertificateEntries) != 2 {
		t.Fatalf("crl entries %d", len(l.RevokedCertificateEntries))
	}
	if sub.Authority.CRLNo != 1 || sub.Authority.CRLExpire.Year() == 9999 {
		t.Fatalf("authority %+v", sub.Authority)
	}
	for _, r := range snap.Revocations {
		if r.CRLNo != 1 {
			t.Fatalf("revocation crlNo %+v", r)
		}
	}
	if DefaultCRLOptions(snap, sub).Number != 2 {
		t.Fatal("next CRL number")
	}
	if err := h.SetCAProperties(ctx, subID, 14, 0); err != nil {
		t.Fatal(err)
	}
	snap, _ = h.Snapshot(ctx)
	if d := DefaultCRLOptions(snap, findCert(snap, subID)); d.NextUpdate.Sub(d.ThisUpdate) != 14*24*time.Hour {
		t.Fatal("crlDays not used")
	}

	// Index file, in the CA's folder named after its authority ID, which
	// for a new CA is its certificate's UUID
	subAuth := findCert(snap, subID).Authority.UUID
	if subAuth != findCert(snap, subID).UUID {
		t.Fatalf("authority ID %s of a new CA", subAuth)
	}
	subDir, err := h.CADir(subAuth)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(s.Dir, "ca", "ca", subAuth); subDir != want {
		t.Fatalf("CA folder %s, want %s", subDir, want)
	}
	leaf := findCert(snap, leafID)
	s.OCSP = true
	if issued, err := h.RenewOCSPResponders(ctx, krOf(t, h), time.Now()); err != nil || len(issued) != 2 {
		t.Fatalf("OCSP responders issued for %v: %v", issued, err)
	}
	if rev := ocspStatus(t, h, subID, leaf.Serial); rev == nil || rev.ReasonBit != 1 {
		t.Fatalf("OCSP: %+v for the revoked leaf", rev)
	}
	if rev := ocspStatus(t, h, subID, findCert(snap, leaf2ID).Serial); rev != nil {
		t.Fatalf("OCSP: %+v for a good leaf", rev)
	}

	// Renew the leaf, revoking the old one
	newLeaf, err := h.Renew(ctx, leaf2ID, RenewOptions{NotBefore: time.Now(), NotAfter: time.Now().AddDate(2, 0, 0),
		Revoke: &Revocation{Reason: pki.ReasonSuperseded}}, krOf(t, h), nil)
	if err != nil {
		t.Fatal(err)
	}
	snap, _ = h.Snapshot(ctx)
	nl, ol := findCert(snap, newLeaf), findCert(snap, leaf2ID)
	if nl.Serial == ol.Serial || nl.IssuerID != subID || nl.KeyID != ol.KeyID || nl.Source != 6 {
		t.Fatalf("renewed leaf %+v", nl)
	}
	revoked := false
	for _, r := range snap.Revocations {
		revoked = revoked || (r.Serial == ol.Serial && r.ReasonBit == 4)
	}
	if !revoked {
		t.Fatal("old certificate not revoked")
	}
	// Renew the intermediate CA, keeping the serial and replacing the old one:
	// children and revocations move to the new certificate.
	newSub, err := h.Renew(ctx, subID, RenewOptions{NotBefore: time.Now(), NotAfter: time.Now().AddDate(5, 0, 0),
		KeepSerial: true, Replace: true}, krOf(t, h), nil)
	if err != nil {
		t.Fatal(err)
	}
	snap, _ = h.Snapshot(ctx)
	if findCert(snap, subID) != nil || findCert(snap, leafID).IssuerID != newSub || findCert(snap, newSub).Serial != sub.Serial {
		t.Fatal("CA renewal did not hand over its certificates")
	}
	n := 0
	for _, r := range snap.Revocations {
		if r.CAID == newSub {
			n++
		}
	}
	if n != 3 {
		t.Fatalf("revocations after CA renewal: %d", n)
	}
	// The renewed CA is a new item but takes over the authority ID and with
	// it the folder; the replaced one in the trash keeps the ID and cannot
	// be restored while the renewed one is live.
	if c := findCert(snap, newSub); c.UUID == subAuth || c.Authority.UUID != subAuth {
		t.Fatalf("renewed CA: uuid %s, authority %s", c.UUID, c.Authority.UUID)
	}
	// Its OCSP responder keeps answering, for old and new certificates.
	if ocspStatus(t, h, newSub, leaf.Serial) == nil || ocspStatus(t, h, newSub, ol.Serial) == nil ||
		ocspStatus(t, h, newSub, nl.Serial) != nil {
		t.Fatal("OCSP of the renewed CA")
	}
	if err := h.Restore(ctx, subID); !errors.Is(err, db.ErrAuthorityInUse) {
		t.Fatalf("restored the replaced CA: %v", err)
	}
}

// ocspStatus asks a CA's OCSP index about a serial number the CA issued.
func ocspStatus(t *testing.T, h *Handle, caID int64, serial string) *db.Revocation {
	t.Helper()
	x, err := h.OCSPIndex(context.Background(), krOf(t, h), nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	id := caIdentity(findCert(mustSnap(t, h), caID))
	for _, i := range x.Issuers() {
		if i.Identity == id {
			issued, rev := i.Status(serial)
			if !issued {
				t.Fatalf("OCSP does not know %s", serial)
			}
			return rev
		}
	}
	t.Fatal("OCSP does not answer for the CA")
	return nil
}
