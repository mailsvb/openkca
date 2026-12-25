package store

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/index"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/vault"
)

// TestIndexFromColumns checks that the index, written from the stored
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
		files := map[int64]string{}
		for _, c := range snap.Certs {
			if c.Authority == nil {
				continue
			}
			dir, err := h.CADir(c.Authority.UUID)
			if err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(filepath.Join(dir, "index.txt"))
			if err != nil {
				t.Fatal(err)
			}
			files[c.ID] = string(b)
		}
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
			if f, ok := files[c.IssuerID]; ok && c.IssuerID != c.ID {
				lines++
				if !strings.Contains("\n"+f, "\n"+want) {
					t.Errorf("%s: %s is not in its CA's index", h.Name, c.Name)
				}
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

	// Without a change the files are left alone.
	snap, _ = h.Snapshot(ctx)
	dir, err := h.CADir(findCert(snap, rootID).Authority.UUID)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "index.txt")
	before, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	h.changed(ctx)
	if after, err := os.Stat(file); err != nil || !os.SameFile(before, after) {
		t.Errorf("index.txt rewritten without a change: %v", err)
	}
}
