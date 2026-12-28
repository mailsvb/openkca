package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/cadir"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/index"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/vault"
)

// TestIndexFromColumns checks that an index line, made from the stored
// subject and validity, is what the certificates themselves say.
func TestIndexFromColumns(t *testing.T) {
	ctx := context.Background()
	s := copyFixtures(t)
	check := func(h *Handle) (lines int) {
		t.Helper()
		snap, err := h.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		for _, c := range snap.Certs {
			info := pki.DescribeCert(c.DER)
			subject, err := pki.RawSubject(c.DER)
			if err != nil {
				t.Fatal(err)
			}
			parsed := &db.Cert{Serial: c.Serial, Subject: subject, NotBefore: info.NotBefore, NotAfter: info.NotAfter}
			rev := revocationOf(snap, c)
			want := index.Entry(parsed, rev, now)
			if got := index.Entry(c, rev, now); got != want {
				t.Errorf("%s: %s: index line\n%q, want\n%q", h.Name, c.Name, got, want)
			}
			if !c.NotBefore.Equal(info.NotBefore) || c.NotAfter.Equal(pki.NoExpiry) != info.NoExpiry {
				t.Errorf("%s: %s: validity %s to %s", h.Name, c.Name, c.NotBefore, c.NotAfter)
			}
			if c.IssuerID != 0 && c.IssuerID != c.ID {
				lines++
			}
		}
		return lines
	}
	n := 0
	for _, name := range []string{"sample", "variants"} {
		h, _ := load(t, s, name)
		n += check(h)
	}

	if err := s.Create(ctx, "fresh", testPassword, vault.Default); err != nil {
		t.Fatal(err)
	}
	h, _ := load(t, s, "fresh")
	kr := krOf(t, h)
	rootID, err := h.Issue(ctx, params("Root", 0), kr)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, v := range []struct {
		name     string
		from, to time.Time
	}{
		{"valid", now.Add(-time.Hour), now.AddDate(0, 1, 0)},
		{"expired", now.AddDate(0, -2, 0), now.AddDate(0, -1, 0)},
		{"future", now.AddDate(0, 1, 0), now.AddDate(0, 2, 0)},
		{"after 2050", now, time.Date(2060, 1, 2, 3, 4, 5, 0, time.UTC)},
		{"no expiry", now, pki.NoExpiry},
		{"Ünïcode / = \\", now, now.AddDate(0, 1, 0)},
	} {
		p := params(v.name, rootID)
		p.NotBefore, p.NotAfter = v.from, v.to
		if _, err := h.Issue(ctx, p, kr); err != nil {
			t.Fatal(err)
		}
	}
	snap, _ := h.Snapshot(ctx)
	if err := h.Revoke(ctx, snap.Certs[1].ID, Revocation{Reason: 4}); err != nil {
		t.Fatal(err)
	}
	if got := check(h); got != 6 {
		t.Errorf("%d index lines checked, want 6", got)
	}
	if n == 0 {
		t.Error("no index lines in the imported databases")
	}
}

// TestIndexFilesRemoved: the index files of an earlier version go when the
// database is opened; everything else in the CA folders stays.
func TestIndexFilesRemoved(t *testing.T) {
	ctx := context.Background()
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Create(ctx, "old", testPassword, testKDF); err != nil {
		t.Fatal(err)
	}
	base := cadir.Base(s.Dir, "old")
	const ca, gone = "01890000-0000-7000-8000-000000000001", "01890000-0000-7000-8000-000000000002"
	for _, f := range []string{ca + "/index.txt", ca + "/index.txt.attr", ca + "/ca.crt", gone + "/index.txt", "notes/index.txt"} {
		os.MkdirAll(filepath.Dir(filepath.Join(base, f)), 0o700)
		if err := os.WriteFile(filepath.Join(base, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	h, err := s.Acquire(ctx, "old")
	if err != nil {
		t.Fatal(err)
	}
	h.Release()
	for f, want := range map[string]bool{ca + "/index.txt": false, ca + "/index.txt.attr": false, ca + "/ca.crt": true, gone: false, "notes/index.txt": true} {
		if _, err := os.Stat(filepath.Join(base, f)); (err == nil) != want {
			t.Errorf("%s: %v", f, err)
		}
	}
}
