package store

import (
	"context"
	"fmt"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
)

// csrIssue returns what a connector issues for a new key from CA caID.
func csrIssue(t testing.TB, caID, connectorID int64) CSRIssue {
	t.Helper()
	key, err := pki.GenerateKey(pki.KeySpec{Type: "EC", Curve: "P-256"})
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.CreateRequest(pki.EmptyName, nil, key, "sha256")
	if err != nil {
		t.Fatal(err)
	}
	return CSRIssue{Name: "device", CSR: csr, Subject: []pki.DNAttr{{Name: "CN", Value: "device.internal"}},
		Ext:      pki.ExtSpec{CA: 2, SubKey: true, AuthKey: true, KeyUse: 1, SubAltName: "DNS:device.internal"},
		SignerID: caID, NotBefore: time.Now(), NotAfter: time.Now().AddDate(0, 1, 0), ConnectorID: connectorID}
}

// checkSnapshot compares the cached snapshot with one read from scratch.
func checkSnapshot(t *testing.T, h *Handle, after string) *db.Snapshot {
	t.Helper()
	snap := mustSnap(t, h)
	want, err := h.DB.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want.Gen = snap.Gen
	if !reflect.DeepEqual(snap, want) {
		t.Fatalf("after %s the cached snapshot differs from the database: %d certificates, stamp %d; want %d, %d",
			after, len(snap.Certs), snap.Stamp, len(want.Certs), want.Stamp)
	}
	return snap
}

// TestSnapshotExtended: certificates a connector issues are added to the
// cached snapshot without a full load; everything else causes one. Either
// way the snapshot is what the database holds.
func TestSnapshotExtended(t *testing.T) {
	ctx := context.Background()
	h, rootID, leafID := ocspDB(t)
	kr := krOf(t, h)
	conn := &db.Connector{Type: db.ConnectorEST, Name: "Devices", Label: "devices", CAID: rootID, Enabled: true, Config: "{}"}
	if err := h.SaveConnector(ctx, conn, ""); err != nil {
		t.Fatal(err)
	}
	p := csrIssue(t, rootID, conn.ID)
	var last int64
	issue := func() {
		t.Helper()
		before := mustSnap(t, h)
		n := len(before.Certs)
		var err error
		if last, _, err = h.IssueCSR(ctx, p, kr); err != nil {
			t.Fatal(err)
		}
		snap := checkSnapshot(t, h, "issuing")
		if snap.Gen != before.Gen {
			t.Error("issuing a certificate read the whole database")
		}
		if len(before.Certs) != n || len(snap.Certs) != n+1 {
			t.Errorf("%d certificates before, now %d and %d", n, len(before.Certs), len(snap.Certs))
		}
	}
	issue()
	issue()
	id := last
	for _, step := range []struct {
		name string
		do   func() error
	}{
		{"revoking", func() error { return h.Revoke(ctx, id, Revocation{Reason: 4}) }},
		{"signing a CRL", func() error { _, err := h.SignCRLNow(ctx, rootID, kr, nil); return err }},
		{"signing the next CRL", func() error { _, err := h.SignCRLNow(ctx, rootID, kr, nil); return err }},
		{"issuing a responder", func() error { return h.IssueOCSPResponder(ctx, rootID, 30, kr, nil) }},
		{"moving to the trash", func() error { return h.Delete(ctx, id) }},
		{"restoring", func() error { return h.Restore(ctx, id) }},
		{"moving to the trash again", func() error { return h.Delete(ctx, id) }},
		{"purging", func() error { _, err := h.Purge(ctx, []int64{id}); return err }},
		{"options", func() error { return h.SetSettings(ctx, map[string]string{"expert": "yes"}) }},
		{"renaming", func() error { return h.Rename(ctx, leafID, "other", "") }},
		{"a key", func() error {
			_, err := h.GenerateKey(ctx, "key", "", pki.KeySpec{Type: "Ed25519"}, kr)
			return err
		}},
		{"a certificate with its key", func() error { _, err := h.Issue(ctx, params("web", rootID), kr); return err }},
		{"renewing the CA", func() error {
			_, err := h.Renew(ctx, rootID, RenewOptions{NotBefore: time.Now(), NotAfter: time.Now().AddDate(3, 0, 0)}, kr, nil)
			return err
		}},
	} {
		gen := mustSnap(t, h).Gen
		if err := step.do(); err != nil {
			t.Fatal(step.name, err)
		}
		if checkSnapshot(t, h, step.name).Gen == gen {
			t.Errorf("%s: no full load", step.name)
		}
		issue()
	}

	// A CSR for a CA certificate is not just another certificate.
	gen := mustSnap(t, h).Gen
	ca := p
	ca.Ext = pki.ExtSpec{CA: 1, SubKey: true, AuthKey: true, KeyUse: 1<<5 | 1<<6}
	if _, _, err := h.IssueCSR(ctx, ca, kr); err != nil {
		t.Fatal(err)
	}
	if checkSnapshot(t, h, "issuing a CA").Gen == gen {
		t.Error("a CA was added without a full load")
	}

	// Purging the newest item sets the highest stamp back.
	issue()
	if err := h.Delete(ctx, last); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Purge(ctx, []int64{last}); err != nil {
		t.Fatal(err)
	}
	checkSnapshot(t, h, "purging the newest item")
	issue()

	// Another change that reached the database but not the cache yet.
	gen = mustSnap(t, h).Gen
	if err := h.DB.Write(ctx, func(tx *db.Tx) error { return tx.Rename(ctx, leafID, "third", "") }); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.IssueCSR(ctx, p, kr); err != nil {
		t.Fatal(err)
	}
	if checkSnapshot(t, h, "renaming and issuing").Gen == gen {
		t.Error("a change between two snapshots was missed")
	}
}

// TestSnapshotParallel issues, reads and changes at the same time.
func TestSnapshotParallel(t *testing.T) {
	ctx := context.Background()
	h, rootID, leafID := ocspDB(t)
	kr := krOf(t, h)
	p := csrIssue(t, rootID, 0)
	mustSnap(t, h)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 10 {
				id, _, err := h.IssueCSR(ctx, p, kr)
				if err != nil {
					t.Error(err)
					return
				}
				if snap, err := h.Snapshot(ctx); err != nil || findCert(snap, id) == nil {
					t.Error("the certificate just issued is missing", err)
				}
			}
		})
	}
	wg.Go(func() {
		for i := range 10 {
			if err := h.Rename(ctx, leafID, fmt.Sprint("name ", i), ""); err != nil {
				t.Error(err)
			}
		}
	})
	wg.Wait()
	if n := len(checkSnapshot(t, h, "parallel work").Certs); n != 42 {
		t.Errorf("%d certificates, want 42", n)
	}
}

// TestDeleteItems: an item that fails does not keep the others, and the
// database is read again once.
func TestDeleteItems(t *testing.T) {
	ctx := context.Background()
	h, rootID, a := ocspDB(t)
	b, c := issueLeaf(t, h, rootID), issueLeaf(t, h, rootID)
	gen := mustSnap(t, h).Gen
	errs := h.DeleteItems(ctx, []int64{a, 99999, b})
	if len(errs) != 3 || errs[0] != nil || errs[1] == nil || errs[2] != nil {
		t.Fatalf("results %v", errs)
	}
	snap := checkSnapshot(t, h, "deleting")
	if findCert(snap, a) != nil || findCert(snap, b) != nil || findCert(snap, c) == nil || findCert(snap, rootID) == nil {
		t.Error("the wrong items are in the trash")
	}
	if snap.Gen != gen+1 {
		t.Errorf("read the database %d times, want once", snap.Gen-gen)
	}
	l, err := h.AuditLog(ctx, 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range l {
		if e.Action == "item.trash" {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d audit entries, want one for each item deleted", n)
	}
}
