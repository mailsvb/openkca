package main

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mailsvb/openkca/internal/auth"
	"github.com/mailsvb/openkca/internal/config"
)

// checkAdmin checks who can sign in with the configuration at path, whose
// text must not have a password hash.
func checkAdmin(t *testing.T, path, username, password string) {
	t.Helper()
	accounts, err := auth.OpenUsers(filepath.Join(filepath.Dir(path), config.DataDirName))
	if err != nil {
		t.Fatal(err)
	}
	if _, n, p := accounts.Check(username, []byte(password)); !n || !p {
		t.Errorf("%s cannot sign in: username %v, password %v", username, n, p)
	}
	if b, _ := os.ReadFile(path); bytes.Contains(b, []byte("password_hash")) {
		t.Error("the configuration has a password hash")
	}
}

// oldConfig writes a configuration as 0.25 did, with a server password.
func oldConfig(t *testing.T, password string) (path, hash string) {
	t.Helper()
	path, hash = filepath.Join(t.TempDir(), config.FileName), auth.HashPassword([]byte(password))
	text := "# mine\ngeneral:\n  listen: \":9443\"\n  # Hash of the server password that protects the whole web UI.\n" +
		"  # Change it with: openkca setup\n  password_hash: \"" + hash + "\"\n  https: true\n"
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, hash
}

// start does what a start of the server does with the account.
func start(t *testing.T, path string) (*auth.UserStore, string, error) {
	t.Helper()
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	accounts, err := openAccount(cfg, slog.New(slog.NewTextHandler(&log, nil)))
	return accounts, log.String(), err
}

// The server password of an old installation becomes admin's.
func TestMigrateServerPassword(t *testing.T) {
	path, hash := oldConfig(t, "serverpass1")
	accounts, _, err := start(t, path)
	if err != nil {
		t.Fatal(err)
	}
	checkAdmin(t, path, "admin", "serverpass1")
	if a := accounts.Admin(); a.PasswordHash != hash || !a.PasswordSet.IsZero() {
		t.Errorf("account %+v", a)
	}
	if b, _ := os.ReadFile(path); string(b) != "# mine\ngeneral:\n  listen: \":9443\"\n  https: true\n" {
		t.Errorf("configuration:\n%s", b)
	}

	// Later starts leave the account alone, whatever the file says.
	if err := accounts.SetUsername(auth.AdministratorID, "sven"); err != nil {
		t.Fatal(err)
	}
	other := auth.HashPassword([]byte("something else"))
	b, _ := os.ReadFile(path)
	os.WriteFile(path, bytes.Replace(b, []byte("general:\n"), []byte("general:\n  password_hash: \""+other+"\"\n"), 1), 0o600)
	accounts, log, err := start(t, path)
	if err != nil || accounts.Admin().Username != "sven" || accounts.Admin().PasswordHash != hash || !strings.Contains(log, "ignored") {
		t.Errorf("second start: %v %+v\n%s", err, accounts.Admin(), log)
	}
	if b, _ := os.ReadFile(path); !bytes.Contains(b, []byte(other)) {
		t.Error("someone's own password_hash was removed")
	}
}

// A configuration that cannot be edited still starts, now and later.
func TestMigrateKeepsOddConfig(t *testing.T) {
	path, hash := oldConfig(t, "serverpass1")
	os.WriteFile(path, []byte("general: {password_hash: \""+hash+"\"}\n"), 0o600)
	for range 2 {
		accounts, log, err := start(t, path)
		if err != nil || accounts.Admin().Username != "admin" || !strings.Contains(log, "remove the line") {
			t.Fatalf("%v\n%s", err, log)
		}
	}
}

func TestNoAccount(t *testing.T) {
	path, _ := oldConfig(t, "x")
	os.WriteFile(path, []byte("general:\n  https: true\n"), 0o600)
	if _, _, err := start(t, path); err == nil || !strings.Contains(err.Error(), "openkca setup") {
		t.Errorf("without an account: %v", err)
	}
	os.WriteFile(path, []byte("general:\n  password_hash: nonsense\n"), 0o600)
	if _, _, err := start(t, path); err == nil {
		t.Error("an invalid hash was accepted")
	}
}

// setup changes the username and the password, also of an installation
// that did not start since the update.
func TestSetupAdmin(t *testing.T) {
	path, _ := oldConfig(t, "serverpass1")
	f := flags("username")
	f.username = "Sven"
	if changed, err := setupUnattended(path, f); err != nil || !changed {
		t.Fatalf("username: %v %v", changed, err)
	}
	checkAdmin(t, path, "sven", "serverpass1")
	if changed, err := setupUnattended(path, f); err != nil || changed {
		t.Fatalf("again: %v %v", changed, err)
	}
	f = flags("password")
	f.password = "serverpass2"
	if changed, err := setupUnattended(path, f); err != nil || !changed {
		t.Fatalf("password: %v %v", changed, err)
	}
	checkAdmin(t, path, "sven", "serverpass2")
	f = flags("username")
	f.username = "a b"
	if _, err := setupUnattended(path, f); err == nil {
		t.Error("a username with a space was accepted")
	}
}

// An administrator who signs in without a password keeps doing so, unless
// setup is given one.
func TestSetupWithoutPassword(t *testing.T) {
	path, _ := oldConfig(t, "serverpass1")
	accounts, _, err := start(t, path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := accounts.Passkeys().Add(auth.Passkey{User: auth.AdministratorID, Label: "Mac", CredentialID: []byte{1}, PublicKey: []byte{2}}); err != nil {
		t.Fatal(err)
	}
	if err := accounts.RemovePassword(auth.AdministratorID); err != nil {
		t.Fatal(err)
	}
	f := flags("username")
	f.username = "sven"
	if _, err := setupUnattended(path, f); err != nil {
		t.Fatalf("username: %v", err)
	}
	accounts, _, err = start(t, path)
	if err != nil || accounts.Admin().Username != "sven" || accounts.Admin().PasswordHash != "" {
		t.Fatalf("%v %+v", err, accounts.Admin())
	}
	f = flags("password")
	f.password = "serverpass2"
	if _, err := setupUnattended(path, f); err != nil {
		t.Fatalf("password: %v", err)
	}
	checkAdmin(t, path, "sven", "serverpass2")
	if accounts, _, _ = start(t, path); len(accounts.Admin().Keys) != 1 {
		t.Error("the passkey is gone")
	}
}
