package session

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/store"
	"github.com/mailsvb/openkca/internal/vault"
)

var cheap = vault.Params{MemoryKiB: 64, Time: 1, Threads: 1}

func handle(t *testing.T) (*store.Store, *store.Handle) {
	t.Helper()
	s, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := s.Create(ctx, "db", []byte("password"), cheap); err != nil {
		t.Fatal(err)
	}
	h, err := s.Acquire(ctx, "db")
	if err != nil {
		t.Fatal(err)
	}
	return s, h
}

func locked(kr *vault.Keyring) bool {
	_, err := kr.Seal([]byte("x"), nil)
	return errors.Is(err, vault.ErrLocked)
}

// Ending a session wipes its keyring and releases the database.
func TestKeyringWiped(t *testing.T) {
	s, h := handle(t)
	m := NewManager(time.Hour)
	kr, err := h.Unlock(context.Background(), []byte("password"))
	if err != nil {
		t.Fatal(err)
	}
	sess := m.Create("srv", "db", h, kr, nil)
	if !sess.Ready() || m.Get("srv", "db") != sess {
		t.Fatal("session not ready")
	}
	if m.Get("other", "db") != nil || m.Get("srv", "other") != nil {
		t.Fatal("session reachable from another browser or database")
	}
	// A new keyring (password change) wipes the old one.
	kr2 := kr.Clone()
	sess.SetKeyring(kr2)
	if !locked(kr) || locked(kr2) {
		t.Fatal("old keyring not wiped on replacement")
	}
	m.EndServer("srv", "test")
	if !locked(kr2) || sess.Keyring() != nil {
		t.Fatal("keyring not wiped when the server session ended")
	}
	// The database was released: it can be opened again by another Store
	// (the lock file is free).
	s2, err := store.New(s.Dir)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := s2.Acquire(context.Background(), "db")
	if err != nil {
		t.Fatalf("database still locked: %v", err)
	}
	h2.Release()
}

// Idle sessions end with the sweep.
func TestIdle(t *testing.T) {
	_, h := handle(t)
	m := NewManager(time.Millisecond)
	kr, _ := h.Unlock(context.Background(), []byte("password"))
	m.Create("srv", "db", h, kr, nil)
	time.Sleep(5 * time.Millisecond)
	m.Sweep()
	if m.Get("srv", "db") != nil || !locked(kr) {
		t.Fatal("idle session survived")
	}
}

func TestConfirm(t *testing.T) {
	m := NewManager(time.Hour)
	s := m.Create("srv", "db", nil, nil, nil)
	if s.Confirmed() {
		t.Fatal("a new session is confirmed")
	}
	s.Confirm()
	s.SetMethod("m1")
	if !s.Confirmed() || s.Method() != "m1" || time.Until(s.ConfirmedUntil()) > ConfirmFor {
		t.Fatal("confirmation not recorded")
	}
	m.End(s.ID, "test")
	if s.Confirmed() {
		t.Fatal("confirmation survives the end of the session")
	}
}

// Requests of one browser arrive in parallel, next to the sweep (for the
// race detector).
func TestGetParallel(t *testing.T) {
	m := NewManager(time.Hour)
	m.Create("srv", "db", nil, nil, nil)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 200 {
				if m.Get("srv", "db") == nil {
					t.Error("session gone")
				}
				m.Sweep()
			}
		})
	}
	wg.Wait()
}

// OnEnd is told about sessions that had their database open, while it still
// is; ending a method's sessions leaves the others and the one kept.
func TestEndReasons(t *testing.T) {
	st, h := handle(t)
	m := NewManager(time.Hour)
	var got []string
	m.OnEnd = func(s *Session, reason string) {
		actor, client := s.User()
		if err := s.Handle.Audit(context.Background(), "database.lock", 0, reason); err != nil {
			t.Error(err)
		}
		got = append(got, actor+" "+client+" "+reason)
	}
	open := func(browser, method, actor string) *Session {
		kr, err := h.Unlock(context.Background(), []byte("password"))
		if err != nil {
			t.Fatal(err)
		}
		hd, err := st.Acquire(context.Background(), "db")
		if err != nil {
			t.Fatal(err)
		}
		s := m.Create(browser, "db", hd, kr, nil)
		s.SetMethod(method)
		s.SetUser(actor, "192.0.2.1")
		return s
	}
	a, _, _ := open("A", "m1", "a"), open("B", "m1", "b"), open("C", "m2", "c")
	m.EndMethod("db", "m1", a.ID, "method removed")
	if m.Get("B", "db") != nil || m.Get("A", "db") == nil || m.Get("C", "db") == nil {
		t.Fatal("wrong sessions ended")
	}
	// Opened again in the same browser: the old session is over.
	again := open("A", "m2", "a2")
	if m.Get("A", "db") != again || a.Ready() {
		t.Fatal("two sessions of one browser on a database")
	}
	m.Create("srv", "waiting.xdb", nil, nil, nil) // nothing open yet: not reported
	m.CloseAll()
	slices.Sort(got)
	want := []string{"a 192.0.2.1 opened again", "a2 192.0.2.1 server stopped", "b 192.0.2.1 method removed", "c 192.0.2.1 server stopped"}
	if !slices.Equal(got, want) {
		t.Fatalf("ended: %q", got)
	}
	h.Release()
}

// Looking at a session does not make it last longer, using it does.
func TestLook(t *testing.T) {
	m := NewManager(time.Hour)
	s := m.Create("srv", "db", nil, nil, nil)
	s.lastSeen = time.Now().Add(-50 * time.Minute)
	if m.Look("srv", "db") != s || m.Left(s) > 11*time.Minute {
		t.Fatalf("looked at: %v left", m.Left(s))
	}
	if m.Get("srv", "db") != s || m.Left(s) < 59*time.Minute {
		t.Fatalf("used: %v left", m.Left(s))
	}
	s.lastSeen = time.Now().Add(-61 * time.Minute)
	if m.Look("srv", "db") != nil || len(m.m) != 0 {
		t.Fatal("an idle session is still there")
	}
}
