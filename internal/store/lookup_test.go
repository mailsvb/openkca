package store

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"
)

// TestLookupChecksOnce: listing a database looks for damage once, and again
// when its file changed; opening it always does.
func TestLookupChecksOnce(t *testing.T) {
	ctx := context.Background()
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Create(ctx, "a", testPassword, testKDF); err != nil {
		t.Fatal(err)
	}
	h, err := s.Acquire(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	// The page the table certs starts on: neither the schema nor the unlock
	// methods need it.
	var page, size int
	if err := h.DB.SQL.QueryRowContext(ctx, "SELECT rootpage FROM sqlite_master WHERE name='certs'").Scan(&page); err != nil {
		t.Fatal(err)
	}
	if err := h.DB.SQL.QueryRowContext(ctx, "PRAGMA page_size").Scan(&size); err != nil {
		t.Fatal(err)
	}
	h.Release()
	path := filepath.Join(s.Dir, "a"+ExtOKCA)
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	bad := slices.Clone(good)
	for i := range size {
		bad[(page-1)*size+i] = 0xff
	}
	now := time.Now().Truncate(time.Second)
	write := func(b []byte, when time.Time) {
		t.Helper()
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, when, when); err != nil {
			t.Fatal(err)
		}
	}
	want := func(what string, st Status) {
		t.Helper()
		i, err := s.Lookup(ctx, "a")
		if err != nil {
			t.Fatal(err)
		}
		if i.Status != st {
			t.Errorf("%s: %s %s, want %s", what, i.Status, i.Detail, st)
		}
		if st == Supported && i.Methods["password"] != 1 {
			t.Errorf("%s: unlock methods %v", what, i.Methods)
		}
	}

	write(good, now)
	want("intact", Supported)
	// Only the test can change a file and keep its time: it shows that the
	// file is not read again.
	write(bad, now)
	want("same size and time", Supported)
	if h, err := s.Acquire(ctx, "a"); err == nil {
		h.Release()
		t.Error("a damaged database was opened")
	}
	write(bad, now.Add(time.Second))
	want("damaged", Invalid)
	want("still damaged", Invalid)
	write(good, now.Add(2*time.Second))
	want("repaired", Supported)

	// While it is open here, its file changes all the time.
	h, err = s.Acquire(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	write(bad, now.Add(3*time.Second))
	want("open", Supported)
	h.Release()
	want("closed", Invalid)
}

// TestLookupWhileIssuing: listing the databases does not get in the way of
// a connector.
func TestLookupWhileIssuing(t *testing.T) {
	ctx := context.Background()
	h, rootID, _ := ocspDB(t)
	kr, p := krOf(t, h), csrIssue(t, rootID, 0)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				l, err := h.store.Scan(ctx)
				if err != nil || len(l) != 1 || l[0].Status != Supported {
					t.Errorf("%+v %v", l, err)
					return
				}
				h2, err := h.store.Acquire(ctx, h.Name)
				if err != nil {
					t.Error(err)
					return
				}
				h2.Release()
			}
		})
	}
	for range 50 {
		if _, _, err := h.IssueCSR(ctx, p, kr); err != nil {
			t.Error(err)
		}
	}
	close(stop)
	wg.Wait()
	checkSnapshot(t, h, "issuing")
}
