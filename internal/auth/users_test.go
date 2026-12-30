package auth

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func openUsers(t *testing.T, dir string) *UserStore {
	t.Helper()
	s, err := OpenUsers(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestAdministrator(t *testing.T) {
	dir := t.TempDir()
	s := openUsers(t, dir)
	if _, n, p := s.Check("", nil); s.Exists() || n || p {
		t.Fatal("there is a user already")
	}
	if _, _, err := s.Add("anna"); err == nil || s.SetUsername(AdministratorID, "x") == nil {
		t.Error("users before the administrator")
	}
	if err := s.CreateAdmin("Jörg", HashPassword([]byte("password1")), time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateAdmin("two", HashPassword([]byte("password1")), time.Time{}); err == nil {
		t.Error("a second administrator")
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
		{"jorg", "password1", false, false},
		{"", "password1", false, false},
		{"Jörg", "password2", true, false},
	} {
		if _, n, p := openUsers(t, dir).Check(tc.name, []byte(tc.pw)); n != tc.n || p != tc.p {
			t.Errorf("%q %q: %v %v", tc.name, tc.pw, n, p)
		}
	}

	// "openkca setup" changes the password while the server runs: renaming
	// must not bring the old one back.
	running := openUsers(t, dir)
	if err := s.SetPasswordHash(AdministratorID, HashPassword([]byte("password2"))); err != nil {
		t.Fatal(err)
	}
	if err := running.SetUsername(AdministratorID, "sven"); err != nil {
		t.Fatal(err)
	}
	if _, n, p := openUsers(t, dir).Check("sven", []byte("password2")); !n || !p {
		t.Errorf("after both changes: %v %v", n, p)
	}
	if err := running.SetUsername(AdministratorID, "no spaces"); !errors.Is(err, ErrUsername) || running.Admin().Username != "sven" {
		t.Errorf("invalid name: %v %q", err, running.Admin().Username)
	}

	// Nothing takes the administrator's account away.
	for what, err := range map[string]error{"remove": running.Remove(AdministratorID), "disable": running.SetDisabled(AdministratorID, true),
		"reset": func() error { _, _, err := running.Reset(AdministratorID); return err }()} {
		if !errors.Is(err, ErrAdministrator) {
			t.Errorf("%s: %v", what, err)
		}
	}
	if _, _, p := running.Check("sven", []byte("password2")); !p {
		t.Error("the administrator cannot sign in any more")
	}
}

func TestManagers(t *testing.T) {
	dir := t.TempDir()
	s := openUsers(t, dir)
	if err := s.CreateAdmin("admin", HashPassword([]byte("password1")), time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ADMIN", "a b", ""} {
		if _, _, err := s.Add(name); err == nil {
			t.Errorf("added %q", name)
		}
	}
	u, token, err := s.Add("Anna")
	redeem := func(token, pw string) (User, error) {
		who, _ := s.ByInvite(token)
		return s.Redeem(u.ID, who.InviteHash, NewLogin{PasswordHash: HashPassword([]byte(pw))})
	}
	if err != nil || u.Role != Manager || u.ID == "" {
		t.Fatalf("%+v %v", u, err)
	}
	if b, _ := os.ReadFile(s.Path()); strings.Contains(string(b), token) {
		t.Error("the token is in the file")
	}
	if _, n, p := s.Check("anna", nil); !n || p {
		t.Error("signed in without a password")
	}
	if _, ok := s.ByInvite(""); ok {
		t.Error("an empty token was accepted")
	}

	// The link works once, and not while the user is deactivated.
	if err := s.SetDisabled(u.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := redeem(token, "password2"); !errors.Is(err, ErrInvite) {
		t.Errorf("deactivated: %v", err)
	}
	s.SetDisabled(u.ID, false)
	if got, err := redeem(token, "password2"); err != nil || got.ID != u.ID {
		t.Fatalf("redeem: %v", err)
	}
	if _, err := redeem(token, "password3"); !errors.Is(err, ErrInvite) {
		t.Errorf("used twice: %v", err)
	}
	if _, _, p := openUsers(t, dir).Check("ANNA", []byte("password2")); !p {
		t.Error("the password does not work")
	}

	// A new link takes everything away that they sign in with and replaces an
	// older link; it expires.
	if _, err := s.Passkeys().Add(testKey(u.ID, "", "Mac", 1)); err != nil {
		t.Fatal(err)
	}
	code, err := s.NewBackupCode(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	first, _, _ := s.Reset(u.ID)
	second, _, err := s.Reset(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, p := s.Check("anna", []byte("password2")); p {
		t.Error("the password works after a reset")
	}
	if _, _, ok := s.CheckBackupCode("anna", code); ok || s.Passkeys().Count(u.ID) != 0 {
		t.Error("the backup code or a passkey is left after a reset")
	}
	if _, ok := s.ByInvite(first); ok {
		t.Error("the older link still works")
	}
	if _, ok := s.ByInvite(second); !ok {
		t.Error("the new link does not work")
	}
	old := InviteFor
	InviteFor = -time.Second
	late, _, _ := s.Reset(u.ID)
	InviteFor = old
	if _, ok := s.ByInvite(late); ok {
		t.Error("an expired link works")
	}

	// Names stay unique, also for the administrator.
	b, _, err := s.Add("bert")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetUsername(b.ID, "aNNa"); !errors.Is(err, ErrUsernameTaken) {
		t.Errorf("rename: %v", err)
	}
	if err := s.SetUsername(AdministratorID, "bert"); !errors.Is(err, ErrUsernameTaken) {
		t.Errorf("rename the administrator: %v", err)
	}
	if l := s.List(); len(l) != 3 || !l[0].Admin() || l[1].Username != "Anna" || l[2].Username != "bert" {
		t.Errorf("list: %+v", l)
	}
	if err := s.Remove(u.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := openUsers(t, dir).ByID(u.ID); ok {
		t.Error("removed user is still there")
	}
	if err := s.Remove(u.ID); !errors.Is(err, ErrNoUser) {
		t.Errorf("removed twice: %v", err)
	}
}

// The file of the version with only an administrator still loads; a file
// that breaks the rules does not.
func TestUsersFile(t *testing.T) {
	dir := t.TempDir()
	h := HashPassword([]byte("password1"))
	path := openUsers(t, dir).Path()
	os.MkdirAll(filepath.Dir(path), 0o700)
	write := func(text string) { os.WriteFile(path, []byte(strings.ReplaceAll(text, "HASH", h)), 0o600) }
	write(`{"users":[{"username":"sven","password_hash":"HASH","created":"2026-12-29T18:00:00Z"}]}`)
	if u, _, p := openUsers(t, dir).Check("sven", []byte("password1")); !p || !u.Admin() || u.ID != AdministratorID {
		t.Errorf("old file: %+v", u)
	}
	const admin = `{"id":"administrator","role":"administrator","username":"a","password_hash":"HASH"}`
	for what, text := range map[string]string{
		"empty": "", "no users": "{}", "empty list": `{"users":[]}`,
		"bad hash":           `{"users":[{"username":"a","password_hash":"x"}]}`,
		"no administrator":   `{"users":[{"id":"x","role":"manager","username":"a","password_hash":"HASH"}]}`,
		"two administrators": `{"users":[` + admin + `,{"id":"x","role":"administrator","username":"b","password_hash":"HASH"}]}`,
		"unknown role":       `{"users":[` + admin + `,{"id":"x","role":"root","username":"b","password_hash":"HASH"}]}`,
		"same name":          `{"users":[` + admin + `,{"id":"x","role":"manager","username":"A","password_hash":"HASH"}]}`,
		"same id":            `{"users":[` + admin + `,{"id":"administrator","role":"manager","username":"b"}]}`,
		"disabled":           `{"users":[{"id":"administrator","role":"administrator","username":"a","password_hash":"HASH","disabled":true}]}`,
	} {
		write(text)
		if _, err := OpenUsers(dir); err == nil {
			t.Errorf("%s was accepted", what)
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
