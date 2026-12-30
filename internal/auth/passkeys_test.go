package auth

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newUsers(t *testing.T) (dir string, s *UserStore, u User) {
	t.Helper()
	dir = t.TempDir()
	s = openUsers(t, dir)
	if err := s.CreateAdmin("admin", HashPassword([]byte("password1")), time.Now()); err != nil {
		t.Fatal(err)
	}
	u, token, err := s.Add("anna")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Redeem(u.ID, inviteHash(token), NewLogin{PasswordHash: HashPassword([]byte("password2"))}); err != nil {
		t.Fatal(err)
	}
	return dir, s, u
}

func testKey(user, typ, label string, id byte) Passkey {
	return Passkey{User: user, Type: typ, Label: label, CredentialID: []byte{id}, PublicKey: []byte{2}}
}

func TestPasskeyStore(t *testing.T) {
	dir, s, u := newUsers(t)
	p := s.Passkeys()
	a, err := p.Add(testKey(u.ID, "", " Mac ", 1))
	if err != nil || a.ID == "" || a.Label != "Mac" || a.Type != TypePasskey {
		t.Fatalf("add: %+v %v", a, err)
	}
	for want, k := range map[error]Passkey{ErrPasskeyDuplicate: testKey(u.ID, "", "mac", 3), ErrPasskeyLabel: testKey(u.ID, "", "", 5),
		ErrPasskeyKnown: testKey(AdministratorID, "", "Other", 1), ErrNoUser: testKey("x", "", "Other", 6)} {
		if _, err := p.Add(k); !errors.Is(err, want) {
			t.Errorf("%v: %v", want, err)
		}
	}
	b, err := p.Add(testKey(u.ID, TypeSecurityKey, "YubiKey", 3))
	if err != nil {
		t.Fatal(err)
	}
	// The same name for another user is fine.
	if _, err := p.Add(testKey(AdministratorID, "", "Mac", 4)); err != nil {
		t.Fatal(err)
	}
	if err := p.Used(b, 7); err != nil {
		t.Fatal(err)
	}
	if err := p.Rename(u.ID, b.ID, "MAC"); !errors.Is(err, ErrPasskeyDuplicate) {
		t.Errorf("renamed to a name in use: %v", err)
	}
	if err := p.Rename(u.ID, b.ID, "yubikey 5"); err != nil {
		t.Fatal(err)
	}
	if err := p.Rename(AdministratorID, b.ID, "x"); !errors.Is(err, ErrNoPasskey) {
		t.Errorf("renamed another user's key: %v", err)
	}
	if fi, err := os.Stat(s.Path()); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode: %v %v", fi, err)
	}

	r := openUsers(t, dir)
	q := r.Passkeys()
	if n, m := q.Total(); n != 2 || m != 1 || q.Count(u.ID) != 2 || !bytes.Equal(q.PRFSalt(), p.PRFSalt()) {
		t.Fatalf("reloaded: %d passkeys, %d security keys", n, m)
	}
	if k, ok := q.ByCredential([]byte{3}); !ok || k.SignCount != 7 || k.LastUsed.IsZero() || k.ID != b.ID || k.User != u.ID || !k.SecurityKey() || k.Label != "yubikey 5" {
		t.Fatalf("reloaded security key: %+v", k)
	}
	if h := r.Admin().Handle; len(h) != 16 || bytes.Equal(h, u.Handle) || !q.KnownHandle(h) || q.KnownHandle(nil) {
		t.Error("user handles")
	}
	if _, err := q.Remove(AdministratorID, a.ID); !errors.Is(err, ErrNoPasskey) {
		t.Errorf("removed another user's key: %v", err)
	}
	if got, err := q.Remove(u.ID, a.ID); err != nil || len(got) != 1 {
		t.Fatalf("remove: %v", err)
	}
	if _, err := q.Remove(u.ID, a.ID); !errors.Is(err, ErrNoPasskey) {
		t.Fatalf("removed twice: %v", err)
	}
	if err := r.Remove(u.ID); err != nil || q.KnownHandle(u.Handle) {
		t.Errorf("remove the user: %v", err)
	}
	if _, ok := q.ByCredential([]byte{3}); ok {
		t.Error("the key of a removed user is still there")
	}
}

// TestLastLogin: something to sign in with always stays, whatever it is.
func TestLastLogin(t *testing.T) {
	_, s, u := newUsers(t)
	p := s.Passkeys()
	for _, id := range []string{AdministratorID, u.ID} {
		if _, err := s.NewBackupCode(id); err != nil {
			t.Fatal(err)
		}
		if err := s.RemovePassword(id); !errors.Is(err, ErrLastLogin) {
			t.Errorf("%s: the only password beside a backup code: %v", id, err)
		}
	}
	k, err := p.Add(testKey(AdministratorID, "", "Mac", 1))
	if err != nil {
		t.Fatal(err)
	}
	y, err := p.Add(testKey(AdministratorID, TypeSecurityKey, "YubiKey", 2))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RemovePassword(AdministratorID); err != nil {
		t.Fatalf("the password beside two keys: %v", err)
	}
	if _, _, ok := s.Check("admin", []byte("password1")); ok {
		t.Error("the removed password works")
	}
	if _, err := p.Remove(AdministratorID, k.ID, y.ID); !errors.Is(err, ErrLastLogin) || p.Count(AdministratorID) != 2 {
		t.Errorf("both keys at once: %v", err)
	}
	if _, err := p.Remove(AdministratorID, k.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Remove(AdministratorID, y.ID); !errors.Is(err, ErrLastLogin) {
		t.Errorf("the last key: %v", err)
	}
	// "openkca set-password" helps an administrator without a password.
	if err := s.SetPasswordHash(AdministratorID, HashPassword([]byte("password3"))); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := s.Check("admin", []byte("password3")); !ok || p.Count(AdministratorID) != 1 {
		t.Error("set-password")
	}
}

func TestRestoreAccount(t *testing.T) {
	dir, s, u := newUsers(t)
	p := s.Passkeys()
	if _, err := p.Add(testKey(u.ID, "", "Old phone", 1)); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := s.CheckBackupCode("anna", ""); ok {
		t.Error("an empty code without a backup code")
	}
	first, err := s.NewBackupCode(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	code, err := s.NewBackupCode(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(s.Path()); bytes.Contains(b, []byte(code)) {
		t.Error("the code is in the file")
	}
	for _, c := range []struct {
		name, code string
		nameOK, ok bool
	}{{"ANNA", strings.ToLower(code), true, true}, {"anna", first, true, false}, {"admin", code, true, false}, {"nobody", code, false, false}, {"anna", "x", true, false}} {
		if _, n, ok := s.CheckBackupCode(c.name, c.code); n != c.nameOK || ok != c.ok {
			t.Errorf("%s %s: %v %v", c.name, c.code, n, ok)
		}
	}

	// What fails changes nothing.
	now, _ := s.ByID(u.ID)
	id := now.BackupCode.ID
	before, _ := os.ReadFile(s.Path())
	taken := testKey("", "", "x", 9)
	if _, err := p.Add(testKey(AdministratorID, "", "Mac", 9)); err != nil {
		t.Fatal(err)
	}
	before, _ = os.ReadFile(s.Path())
	for name, f := range map[string]func() error{
		"another code": func() error {
			_, _, _, err := s.Restore(u.ID, "x", NewLogin{PasswordHash: HashPassword([]byte("password9"))})
			return err
		},
		"no code":     func() error { _, _, _, err := s.Restore(AdministratorID, "", NewLogin{Key: &taken}); return err },
		"nothing new": func() error { _, _, _, err := s.Restore(u.ID, id, NewLogin{}); return err },
		"no name": func() error {
			k := testKey("", "", "", 8)
			_, _, _, err := s.Restore(u.ID, id, NewLogin{Key: &k})
			return err
		},
		"known key": func() error { _, _, _, err := s.Restore(u.ID, id, NewLogin{Key: &taken}); return err },
	} {
		if f() == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if after, _ := os.ReadFile(s.Path()); !bytes.Equal(before, after) {
		t.Fatal("a failure changed the file")
	}

	k := testKey("", TypeSecurityKey, "New key", 5)
	old, after, next, err := s.Restore(u.ID, id, NewLogin{Key: &k})
	if err != nil {
		t.Fatal(err)
	}
	if len(old.Keys) != 1 || old.PasswordHash == "" || len(after.Keys) != 1 || after.PasswordHash != "" || next == code {
		t.Fatalf("restore: %+v -> %+v", old, after)
	}
	r := openUsers(t, dir)
	if _, _, ok := r.Check("anna", []byte("password2")); ok {
		t.Error("the old password works")
	}
	if _, ok := r.Passkeys().ByCredential([]byte{1}); ok {
		t.Error("the old passkey is still there")
	}
	if _, _, ok := r.CheckBackupCode("anna", code); ok {
		t.Error("the used code works")
	}
	if _, _, ok := r.CheckBackupCode("anna", next); !ok {
		t.Error("the new code does not work")
	}
	if _, _, _, err := r.Restore(u.ID, id, NewLogin{Key: &k}); !errors.Is(err, ErrBackupCode) {
		t.Errorf("restored twice: %v", err)
	}
	if _, _, ok := r.Check("admin", []byte("password1")); !ok || r.Passkeys().Count(AdministratorID) != 1 {
		t.Error("the restore changed another user")
	}
}

// TestLoginKeys: the answer for a name does not tell whether there is such
// a user with a security key.
func TestLoginKeys(t *testing.T) {
	dir, s, u := newUsers(t)
	p := s.Passkeys()
	long := testKey(u.ID, TypeSecurityKey, "YubiKey", 1)
	long.CredentialID = bytes.Repeat([]byte{7}, 64)
	if _, err := p.Add(long); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Add(testKey(AdministratorID, "", "Mac", 2)); err != nil {
		t.Fatal(err)
	}
	if ids, who, ok := p.LoginKeys("Anna"); !ok || who.ID != u.ID || len(ids) != 1 || !bytes.Equal(ids[0], long.CredentialID) {
		t.Fatalf("anna: %v %v", ids, ok)
	}
	seen := map[string]bool{}
	for _, name := range []string{"admin", "nobody", "somebody", "a b"} {
		ids, who, ok := p.LoginKeys(name)
		if ok || who.ID != "" || len(ids) == 0 || len(ids[0]) != 64 {
			t.Errorf("%s: %v %v", name, ids, ok)
		}
		again, _, _ := openUsers(t, dir).Passkeys().LoginKeys(strings.ToUpper(name))
		if len(again) != len(ids) || !bytes.Equal(again[0], ids[0]) || seen[string(ids[0])] {
			t.Errorf("%s: another answer the second time, or that of another name", name)
		}
		seen[string(ids[0])] = true
	}
}

// TestTakeOverPasskeys: an installation of version 1 kept its passkeys in a
// file of their own. They move once, with the salt that opens databases.
func TestTakeOverPasskeys(t *testing.T) {
	handle := bytes.Repeat([]byte{7}, 16)
	salt := bytes.Repeat([]byte{9}, 32)
	h64, s64 := base64.StdEncoding.EncodeToString(handle), base64.StdEncoding.EncodeToString(salt)
	hash := HashPassword([]byte("password1"))
	users := `{"users":[{"id":"administrator","role":"administrator","username":"a","password_hash":"` + hash + `"},{"id":"x","role":"manager","username":"b","password_hash":"` + hash + `"}]}`
	const key = `"label":"Mac","sign_count":3,"public_key":"Ag=="`
	for name, keys := range map[string]string{
		"several users": `{"user_handles":{"administrator":"` + h64 + `","gone":"` + h64 + `"},"prf_salt":"` + s64 + `","passkeys":[{"id":"k1","user":"administrator","credential_id":"AQ==",` + key + `},{"id":"k2","user":"gone","credential_id":"BQ==",` + key + `}]}`,
		"one user":      `{"user_id":"` + h64 + `","prf_salt":"` + s64 + `","passkeys":[{"id":"k1","credential_id":"AQ==",` + key + `}]}`,
	} {
		dir := t.TempDir()
		path := filepath.Join(dir, StateDir, UsersFile)
		os.MkdirAll(filepath.Dir(path), 0o700)
		oldPath := filepath.Join(filepath.Dir(path), oldPasskeysFile)
		os.WriteFile(oldPath, []byte(keys), 0o600)

		// Before there is an administrator nothing is lost.
		if s := openUsers(t, dir); s.Exists() {
			t.Fatal("a user from nowhere")
		}
		os.WriteFile(path, []byte(users), 0o600)
		s := openUsers(t, dir)
		check := func(s *UserStore, what string) {
			t.Helper()
			k, ok := s.Passkeys().ByCredential([]byte{1})
			if n, _ := s.Passkeys().Total(); !ok || n != 1 || k.User != AdministratorID || k.ID != "k1" || k.SignCount != 3 || k.SecurityKey() ||
				!bytes.Equal(s.Admin().Handle, handle) || !bytes.Equal(s.Passkeys().PRFSalt(), salt) {
				t.Fatalf("%s, %s: %d passkeys, %+v", name, what, n, k)
			}
		}
		check(s, "taken over")
		if _, err := os.Stat(oldPath); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: the old file is still in place: %v", name, err)
		}
		if _, err := os.Stat(oldPath + ".old"); err != nil {
			t.Errorf("%s: the old file is gone: %v", name, err)
		}
		// It is not read again: a removed passkey must not come back.
		os.WriteFile(oldPath, []byte(keys), 0o600)
		check(openUsers(t, dir), "opened again")
		if _, err := s.Passkeys().Remove(AdministratorID, "k1"); err != nil {
			t.Fatal(err)
		}
		if n, _ := openUsers(t, dir).Passkeys().Total(); n != 0 {
			t.Errorf("%s: the removed passkey came back", name)
		}
	}

	// The account of a server password from before 0.26 is made later.
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, StateDir), 0o700)
	oldPath := filepath.Join(dir, StateDir, oldPasskeysFile)
	os.WriteFile(oldPath, []byte(`{"user_id":"`+h64+`","prf_salt":"`+s64+`","passkeys":[{"id":"k1","credential_id":"AQ==",`+key+`}]}`), 0o600)
	s := openUsers(t, dir)
	if err := s.CreateAdmin("admin", hash, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if k, ok := openUsers(t, dir).Passkeys().ByCredential([]byte{1}); !ok || k.User != AdministratorID || !bytes.Equal(s.Admin().Handle, handle) {
		t.Errorf("a server password's passkey: %+v", k)
	}

	// A file that is damaged stops it rather than losing passkeys.
	for what, text := range map[string]string{"damaged": "{", "short salt": `{"user_handles":{},"prf_salt":"AAEC","passkeys":[]}`,
		"no handle": `{"user_handles":{},"passkeys":[{"id":"k","user":"x","credential_id":"AQ==","public_key":"Ag=="}]}`} {
		dir := t.TempDir()
		path := filepath.Join(dir, StateDir, UsersFile)
		os.MkdirAll(filepath.Dir(path), 0o700)
		os.WriteFile(path, []byte(users), 0o600)
		os.WriteFile(filepath.Join(filepath.Dir(path), oldPasskeysFile), []byte(text), 0o600)
		if _, err := OpenUsers(dir); err == nil {
			t.Errorf("%s passkeys were accepted", what)
		}
		if b, _ := os.ReadFile(path); string(b) != users {
			t.Errorf("%s passkeys: the users' file was changed", what)
		}
	}
}

// TestUsersFileVersion: a file of a newer version is not touched.
func TestUsersFileVersion(t *testing.T) {
	dir, s, _ := newUsers(t)
	b, _ := os.ReadFile(s.Path())
	var f map[string]any
	json.Unmarshal(b, &f)
	if f["version"] != float64(usersVersion) {
		t.Fatalf("version %v", f["version"])
	}
	f["version"] = usersVersion + 1
	b, _ = json.Marshal(f)
	os.WriteFile(s.Path(), b, 0o600)
	if _, err := OpenUsers(dir); err == nil || !strings.Contains(err.Error(), "newer version") {
		t.Errorf("opened: %v", err)
	}
	if s.SetUsername(AdministratorID, "x") == nil {
		t.Error("written over")
	}
}
