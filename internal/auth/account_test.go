package auth

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestAccountStore(t *testing.T) {
	dir := t.TempDir()
	open := func() *AccountStore {
		t.Helper()
		s, err := OpenAccount(dir)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open()
	if n, p := s.Check("", nil); s.Exists() || n || p {
		t.Fatal("there is an account already")
	}
	if err := s.SetUsername("x"); err == nil {
		t.Error("renamed nobody")
	}
	if err := s.Create("Jörg", HashPassword([]byte("password1")), time.Time{}); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(s.Path()); fi.Mode().Perm()&0o077 != 0 {
		t.Errorf("mode %v", fi.Mode())
	}
	for _, tc := range []struct {
		name, pw string
		n, p     bool
	}{
		{"Jörg", "password1", true, true},
		{" jÖRG ", "password1", true, true},
		{"jo\u0308rg", "password1", true, true}, // decomposed
		{"jorg", "password1", false, true},
		{"", "password1", false, true},
		{"Jörg", "password2", true, false},
	} {
		if n, p := open().Check(tc.name, []byte(tc.pw)); n != tc.n || p != tc.p {
			t.Errorf("%q %q: %v %v", tc.name, tc.pw, n, p)
		}
	}

	// "openkca setup" changes the password while the server runs: renaming
	// must not bring the old one back.
	running := open()
	if err := s.SetPasswordHash(HashPassword([]byte("password2"))); err != nil {
		t.Fatal(err)
	}
	if err := running.SetUsername("sven"); err != nil {
		t.Fatal(err)
	}
	if n, p := open().Check("sven", []byte("password2")); !n || !p {
		t.Errorf("after both changes: %v %v", n, p)
	}
	if err := running.SetUsername("no spaces"); err == nil || running.Get().Username != "sven" {
		t.Errorf("invalid name: %v %q", err, running.Get().Username)
	}

	// A damaged file is no reason to start without an administrator.
	for _, text := range []string{"", "{}", `{"users":[]}`, `{"users":[{"username":"a","password_hash":"x"}]}`} {
		os.WriteFile(s.Path(), []byte(text), 0o600)
		if _, err := OpenAccount(dir); err == nil {
			t.Errorf("%q was accepted", text)
		}
	}
}

func TestValidUsername(t *testing.T) {
	for name, want := range map[string]bool{"admin": true, "sven.b@example.org": true, "a_b-c+1": true, "Zoë": true,
		"": false, " ": false, "a b": false, "a\nb": false, `a"b`: false, "a(b)": false,
		strings.Repeat("ä", 64): true, strings.Repeat("a", 65): false} {
		if _, ok := ValidUsername(name); ok != want {
			t.Errorf("%q: %v", name, ok)
		}
	}
}
