package auth

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPasskeyStore(t *testing.T) {
	dir := t.TempDir()
	p, err := OpenPasskeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	if p.Total() != 0 || len(p.Handle("u")) != 16 {
		t.Fatalf("new store: %d passkeys, user id %x", p.Total(), p.Handle("u"))
	}
	uid := p.Handle("u")
	a, err := p.Add(Passkey{User: "u", Label: " Mac ", CredentialID: []byte{1}, PublicKey: []byte{2}})
	if err != nil || a.ID == "" || a.Label != "Mac" {
		t.Fatalf("add: %+v %v", a, err)
	}
	if _, err := p.Add(Passkey{User: "u", Label: "mac", CredentialID: []byte{3}, PublicKey: []byte{4}}); !errors.Is(err, ErrPasskeyDuplicate) {
		t.Fatalf("duplicate label: %v", err)
	}
	if _, err := p.Add(Passkey{User: "u", Label: "Other", CredentialID: []byte{1}, PublicKey: []byte{4}}); !errors.Is(err, ErrPasskeyKnown) {
		t.Fatalf("known credential: %v", err)
	}
	if _, err := p.Add(Passkey{User: "u", Label: "", CredentialID: []byte{5}, PublicKey: []byte{4}}); !errors.Is(err, ErrPasskeyLabel) {
		t.Fatalf("empty label: %v", err)
	}
	b, err := p.Add(Passkey{User: "u", Label: "Phone", CredentialID: []byte{3}, PublicKey: []byte{4}})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Used([]byte{3}, 7); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(dir, StateDir, PasskeysFile)
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode: %v %v", fi, err)
	}
	q, err := OpenPasskeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	if string(q.Handle("u")) != string(uid) || q.Count("u") != 2 {
		t.Fatalf("reloaded: user id changed or %d passkeys", q.Count("u"))
	}
	if k, ok := q.ByCredential([]byte{3}); !ok || k.SignCount != 7 || k.LastUsed.IsZero() || k.ID != b.ID {
		t.Fatalf("reloaded phone: %+v", k)
	}
	if _, ok, err := q.Remove("u", a.ID); !ok || err != nil {
		t.Fatalf("remove: %v %v", ok, err)
	}
	if _, ok, _ := q.Remove("u", a.ID); ok {
		t.Fatal("removed twice")
	}
	if q.Count("u") != 1 || q.List("u")[0].Label != "Phone" {
		t.Fatalf("after remove: %+v", q.List("u"))
	}

	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenPasskeys(dir); err == nil {
		t.Fatal("a corrupt file was accepted")
	}
}

// TestPasskeyPRFSalt: the salt of the server passkey logins is made once
// and never changes; a file from before it gets one when opened.
func TestPasskeyPRFSalt(t *testing.T) {
	dir := t.TempDir()
	p, err := OpenPasskeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	salt := p.PRFSalt()
	if len(salt) != PRFSaltLen {
		t.Fatalf("salt %x", salt)
	}
	path := filepath.Join(dir, StateDir, PasskeysFile)
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a store without passkeys wrote its file: %v", err)
	}
	p.Handle("u")
	if _, err := p.Add(Passkey{User: "u", Label: "Mac", CredentialID: []byte{1}, PublicKey: []byte{2}}); err != nil {
		t.Fatal(err)
	}
	q, err := OpenPasskeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(q.PRFSalt(), salt) {
		t.Fatal("salt changed on reopening")
	}

	// A file from before the salt: it gets one, saved at once.
	b, _ := os.ReadFile(path)
	old := strings.Replace(string(b), `"prf_salt": "`+base64.StdEncoding.EncodeToString(salt)+`",`, "", 1)
	if old == string(b) {
		t.Fatalf("salt not in the file: %s", b)
	}
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := OpenPasskeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	s, err := OpenPasskeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.PRFSalt()) != PRFSaltLen || !bytes.Equal(r.PRFSalt(), s.PRFSalt()) || bytes.Equal(r.PRFSalt(), salt) {
		t.Fatal("the salt of an older file was not made and saved once")
	}

	// A salt of the wrong length is refused.
	bad := strings.Replace(old, `"passkeys":`, `"prf_salt": "AAEC", "passkeys":`, 1)
	if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenPasskeys(dir); err == nil {
		t.Fatal("a short salt was accepted")
	}
}

// Passkeys belong to one user each; those from before there were several
// are the administrator's.
func TestPasskeysPerUser(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, StateDir, PasskeysFile)
	os.MkdirAll(filepath.Dir(path), 0o700)
	handle := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 16))
	os.WriteFile(path, []byte(`{"user_id":"`+handle+`","prf_salt":"`+base64.StdEncoding.EncodeToString(make([]byte, 32))+
		`","passkeys":[{"id":"k1","label":"Mac","credential_id":"AQ==","public_key":"Ag=="}]}`), 0o600)
	p, err := OpenPasskeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	if k, _ := p.ByCredential([]byte{1}); k.User != AdministratorID || !bytes.Equal(p.Handle(AdministratorID), bytes.Repeat([]byte{7}, 16)) {
		t.Fatalf("old passkey: %+v", k)
	}
	if _, err := p.Add(Passkey{User: "anna", Label: "Mac", CredentialID: []byte{3}, PublicKey: []byte{4}}); err == nil {
		t.Error("added a passkey for a user without a handle")
	}
	h := p.Handle("anna")
	if bytes.Equal(h, p.Handle(AdministratorID)) || p.KnownHandle(nil) || !p.KnownHandle(h) {
		t.Error("handles")
	}
	k, err := p.Add(Passkey{User: "anna", Label: "Mac", CredentialID: []byte{3}, PublicKey: []byte{4}})
	if err != nil {
		t.Fatalf("the same name for another user: %v", err)
	}
	if _, ok, _ := p.Remove(AdministratorID, k.ID); ok {
		t.Error("removed somebody else's passkey")
	}
	q, err := OpenPasskeys(dir)
	if err != nil || q.Count("anna") != 1 || q.Count(AdministratorID) != 1 || !bytes.Equal(q.Handle("anna"), h) {
		t.Fatalf("reloaded: %v", err)
	}
	if err := q.RemoveUser("anna"); err != nil || q.Count("anna") != 0 || q.Total() != 1 || q.KnownHandle(h) {
		t.Errorf("remove user: %v, %d left", err, q.Total())
	}
}
