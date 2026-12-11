package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/mailsvb/openkca/internal/auth"
	"github.com/mailsvb/openkca/internal/config"
)

func TestCanWrite(t *testing.T) {
	dir := t.TempDir()
	if err := canWrite(filepath.Join(dir, "new", "folder")); err != nil {
		t.Fatalf("new folder: %v", err)
	}
	if entries, _ := os.ReadDir(filepath.Join(dir, "new", "folder")); len(entries) != 0 {
		t.Errorf("left %d files behind", len(entries))
	}
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		return // mode bits do not stop Windows or root
	}
	ro := filepath.Join(dir, "ro")
	os.Mkdir(ro, 0o500)
	if err := canWrite(ro); err == nil {
		t.Error("a read-only folder counts as writable")
	}
}

// firstRunFiles makes the self-issued certificate the wizard is served
// with, next to a configuration file that does not exist yet.
func firstRunFiles(t *testing.T) (path, cert, key string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), config.FileName)
	if _, err := auth.NewCertManager(filepath.Join(filepath.Dir(path), config.DataDirName), "", ""); err != nil {
		t.Fatal(err)
	}
	cert, key = selfIssuedFiles(path)
	return path, cert, key
}

func TestApplyFirstRunHTTPS(t *testing.T) {
	path, cert, key := firstRunFiles(t)
	if err := applyFirstRun(path, []byte("correct horse"), true, "ca.example.org"); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	g := cfg.General
	if !g.TLS() || g.TLSCert != "" || g.WebAuthn.RPID != "ca.example.org" || g.Listen != config.DefaultListen ||
		cfg.CRL.ListenAddr() != config.DefaultCRLListen {
		t.Errorf("general = %+v, crl = %q", g, cfg.CRL.ListenAddr())
	}
	if !auth.CheckPassword(g.PasswordHash, []byte("correct horse")) {
		t.Error("the password hash does not match")
	}
	for _, f := range []string{cert, key} {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("HTTPS removed %s: %v", f, err)
		}
	}
	if err := applyFirstRun(path, []byte("another one"), true, ""); err == nil {
		t.Error("an existing configuration was overwritten")
	}
}

func TestApplyFirstRunHTTP(t *testing.T) {
	path, cert, key := firstRunFiles(t)
	if err := applyFirstRun(path, []byte("correct horse"), false, ""); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.General.TLS() || cfg.General.WebAuthn.Enabled() {
		t.Errorf("general = %+v", cfg.General)
	}
	for _, f := range []string{cert, key} {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Errorf("%s is still there (%v)", f, err)
		}
	}
}
