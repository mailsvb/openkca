package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/mailsvb/openkca/internal/auth"
	"github.com/mailsvb/openkca/internal/config"
)

func loadConfig(t *testing.T, path string) *config.Config {
	t.Helper()
	c, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestSetupTerminal answers the questions of "openkca setup", wrongly at
// first, and then asks again to change a few things.
func TestSetupTerminal(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, config.FileName)
	cert, key := writePair(t, dir)
	args := []string{"setup", "--config", path}

	tt := newTerminal(t).run(func() error { return command(args) })
	tt.answer("Serve the web UI over HTTPS", "maybe").expect("Answer y or n.")
	tt.answer("[y/N]: ", "y")
	tt.answer("(- = self-issued) [-]: ", cert).answer("TLS key of that certificate", "")
	tt.expect("the TLS key is missing")
	tt.answer("["+cert+"]: ", "").answer("TLS key of that certificate", key)
	tt.answer("Web UI port (HTTPS) [9080]: ", "http").expect("Enter a port number from 1 to 65535.")
	tt.answer("[9080]: ", "0").expect("Enter a port number")
	tt.answer("[9080]: ", "9443")
	tt.answer("CRL port (plain HTTP, 0 = off) [9081]: ", "9443").expect("choose another one")
	tt.answer("[9081]: ", "")
	tt.answer("Administrator's username [admin]: ", "a b").expect("the username must have")
	tt.answer("[admin]: ", "sven")
	tt.password("Password for sven: ", "short").expect("at least 8 characters")
	tt.password("Password for sven: ", "serverpass1").password("Repeat: ", "serverpass2").expect("do not match")
	tt.password("Password for sven: ", "serverpass1").password("Repeat: ", "serverpass1")
	if err := tt.end(); err != nil {
		t.Fatalf("%v\n%s", err, tt.out.String())
	}
	tt.expect("The web UI is at https://<this host>:9443/")
	c := loadConfig(t, path)
	if g := c.General; !g.TLS() || g.TLSCert != cert || g.TLSKey != key || g.Listen != ":9443" || c.CRL.ListenAddr() != ":9081" {
		t.Errorf("%+v %q", g, c.CRL.ListenAddr())
	}
	checkAdmin(t, path, "sven", "serverpass1")

	// Enter everywhere changes nothing and asks for no restart.
	before, _ := os.ReadFile(path)
	tt.run(func() error { return command(args) })
	tt.answer("[Y/n]: ", "").answer("["+cert+"]: ", "").answer("[9443]: ", "").answer("[9081]: ", "")
	tt.answer("[sven]: ", "").password("(Enter keeps the current one): ", "")
	if err := tt.end(); err != nil {
		t.Fatal(err)
	}
	tt.expect("Nothing changed.")
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Errorf("changed:\n%s", after)
	}

	// Plain HTTP without a CRL server, and back to one.
	tt.run(func() error { return command(args) })
	tt.answer("[Y/n]: ", "no").answer("Web UI port (plain HTTP) [9443]: ", "").answer("[9081]: ", "0")
	tt.answer("[sven]: ", "").password("(Enter keeps the current one): ", "")
	if err := tt.end(); err != nil {
		t.Fatal(err)
	}
	tt.expect("put a TLS proxy in front of it").expect("Restart OpenKCA to apply the changes.")
	if c := loadConfig(t, path); c.General.TLS() || c.CRL.ListenAddr() != "" {
		t.Errorf("%+v", c)
	}
	tt.run(func() error { return command(args) })
	tt.answer("[y/N]: ", "").answer("[9443]: ", "").answer("CRL port (plain HTTP, 0 = off) [0]: ", "9082")
	tt.answer("[sven]: ", "").password("(Enter keeps the current one): ", "")
	if err := tt.end(); err != nil {
		t.Fatal(err)
	}
	if c := loadConfig(t, path); c.CRL.ListenAddr() != ":9082" {
		t.Errorf("CRL server at %q", c.CRL.ListenAddr())
	}
	checkAdmin(t, path, "sven", "serverpass1")
}

// TestSetupCancelled: the input ends at each question in turn. Nothing is
// written.
func TestSetupCancelled(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, config.FileName)
	cert, _ := writePair(t, dir)
	type step struct{ prompt, answer string }
	// At the password only Ctrl-C ends it: Ctrl-D does nothing there.
	steps := []step{{"HTTPS (no: plain HTTP behind a TLS proxy)", "y"}, {"TLS certificate", "-"}, {"Web UI port", ""}, {"CRL port", ""},
		{"username", ""}}
	cancel := func(name string, steps []step) {
		tt := newTerminal(t).run(func() error { _, err := runSetup(path); return err })
		for _, s := range steps {
			tt.answer(s.prompt, s.answer)
		}
		if err := tt.end(); !errors.Is(err, io.EOF) {
			t.Errorf("%s: %v\n%s", name, err, tt.out.String())
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("%s: wrote a configuration", name)
		}
	}
	for i := range steps {
		cancel(steps[i].prompt, append(slices.Clone(steps[:i]), step{steps[i].prompt, "^D"}))
	}
	cancel("the TLS key", []step{steps[0], {"TLS certificate", cert}, {"TLS key", "^D"}})
}

// TestSetupPasskeyOnly: an administrator who signs in with a passkey is not
// made to set a password.
func TestSetupPasskeyOnly(t *testing.T) {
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
	tt := newTerminal(t).run(func() error { return setup([]string{"--config", path}) })
	tt.answer("[Y/n]: ", "").answer("[-]: ", "").answer("[9443]: ", "").answer("[9081]: ", "")
	tt.answer("[admin]: ", "sven").password("(Enter leaves the account without one, as it is): ", "")
	if err := tt.end(); err != nil {
		t.Fatal(err)
	}
	accounts, _, err = start(t, path)
	if err != nil || accounts.Admin().Username != "sven" || accounts.Admin().PasswordHash != "" {
		t.Errorf("%v %+v", err, accounts.Admin())
	}
}

func TestSetPassword(t *testing.T) {
	path := writeHealthConfig(t, "  https: false\n")
	initial := filepath.Join(filepath.Dir(path), initialPassword)
	if err := os.WriteFile(initial, []byte("serverpass1"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"set-password", "--config", path}
	tt := newTerminal(t).run(func() error { return command(args) })
	tt.password("New password for admin: ", "short")
	if err := tt.end(); !errors.Is(err, errShortPassword) {
		t.Errorf("short: %v", err)
	}
	tt.run(func() error { return command(args) })
	tt.password("New password for admin: ", "serverpass2").password("Repeat: ", "serverpass3")
	wantError(t, "different", tt.end(), "do not match")
	checkAdmin(t, path, "admin", "serverpass1")
	if _, err := os.Stat(initial); err != nil {
		t.Error("a failure removed the initial password")
	}
	tt.run(func() error { return command(args) })
	tt.password("New password for admin: ", "serverpass2").password("Repeat: ", "serverpass2")
	if err := tt.end(); err != nil {
		t.Fatal(err)
	}
	tt.expect("Removed " + initial).expect("Restart OpenKCA")
	checkAdmin(t, path, "admin", "serverpass2")
	if _, err := os.Stat(initial); !os.IsNotExist(err) {
		t.Error("the initial password is still there")
	}

	withStdin(t, "serverpass3\n")
	if err := command(args); err != nil {
		t.Fatalf("from a pipe: %v", err)
	}
	checkAdmin(t, path, "admin", "serverpass3")
	withStdin(t, "")
	if err := command(args); !errors.Is(err, io.EOF) {
		t.Errorf("nothing to read: %v", err)
	}
	withStdin(t, "serverpass4") // without an end of line
	if err := command(args); err != nil {
		t.Fatal(err)
	}
	checkAdmin(t, path, "admin", "serverpass4")
	wantError(t, "argument", setPassword([]string{"secret123"}), `unexpected argument "secret123"`)
	wantError(t, "no file", setPassword([]string{"--config", filepath.Join(t.TempDir(), "c.yaml")}), "there is no configuration file")
	os.WriteFile(path, []byte("nonsense: 1\n"), 0o600)
	wantError(t, "broken file", command(args), "nonsense")
}

// TestOfferRestart uses a systemctl of its own, first in the PATH.
func TestOfferRestart(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	systemctl := func(status int) {
		t.Helper()
		script := fmt.Sprintf("#!/bin/sh\necho \"$@\" >> %q\nexit %d\n", log, status)
		if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	called := func() string { b, _ := os.ReadFile(log); os.Remove(log); return string(b) }
	systemctl(0)
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))

	tt := newTerminal(t).run(func() error { return offerRestart("openkca", false) })
	tt.answer("Restart the openkca service now? [Y/n]: ", "")
	if err := tt.end(); err != nil || called() != "restart openkca\n" {
		t.Errorf("restart: %v", err)
	}
	tt.expect("Restarted the openkca service.")
	for _, no := range []string{"n", "^D"} {
		tt.run(func() error { return offerRestart("openkca", false) }).answer("[Y/n]: ", no)
		if err := tt.end(); err != nil || called() != "" {
			t.Errorf("%s: %v", no, err)
		}
		tt.expect("sudo systemctl restart openkca")
	}
	if err := offerRestart("openkca", true); err != nil || called() != "" {
		t.Errorf("unattended: %v", err)
	}
	tt.expect("sudo systemctl restart openkca")
	systemctl(1)
	tt.run(func() error { return offerRestart("openkca", false) }).answer("[Y/n]: ", "y")
	wantError(t, "systemctl fails", tt.end(), "restarting the openkca service")

	// This is no package build: no service is asked to restart.
	for _, path := range []string{"", filepath.Join(dir, config.FileName)} {
		if _, err := os.Stat("/etc/systemd/system/openkca.service"); err == nil {
			t.Skip("OpenKCA is installed here")
		}
		if name := installedService(path); name != "" {
			t.Errorf("%q belongs to %s", path, name)
		}
	}
}

// TestWithoutFolder: the folder the command was started in is gone.
func TestWithoutFolder(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func() error{
		"setup":        func() error { return setup([]string{"--config", "c.yaml"}) },
		"set-password": func() error { return setPassword([]string{"--config", "c.yaml"}) },
		"first start":  func() error { return firstRun(t.Context(), "c.yaml", discard) },
		"certificate":  func() error { _, _, err := checkPair("c.pem", "/k.pem"); return err },
		"key":          func() error { _, _, err := checkPair("/c.pem", "k.pem"); return err },
	} {
		if err := f(); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: %v", name, err)
		}
	}
	tt := newTerminal(t).run(func() error { _, err := runSetup("c.yaml"); return err })
	if err := tt.end(); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("questions: %v", err)
	}
	tt.run(func() error { _, err := runSetup(writeHealthConfig(t, "  color: red\n")); return err })
	wantError(t, "questions about a broken file", tt.end(), "color")
}
