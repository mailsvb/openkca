package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/config"
	"github.com/mailsvb/openkca/internal/tlscert"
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
	if _, err := tlscert.New(filepath.Join(filepath.Dir(path), config.DataDirName), config.General{}); err != nil {
		t.Fatal(err)
	}
	cert, key = selfIssuedFiles(path)
	return path, cert, key
}

func TestApplyFirstRunHTTPS(t *testing.T) {
	path, cert, key := firstRunFiles(t)
	if err := applyFirstRun(path, "sven", []byte("correct horse"), true, "ca.example.org"); err != nil {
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
	checkAdmin(t, path, "sven", "correct horse")
	for _, f := range []string{cert, key} {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("HTTPS removed %s: %v", f, err)
		}
	}
	if err := applyFirstRun(path, "sven", []byte("another one"), true, ""); err == nil {
		t.Error("an existing account was overwritten")
	}
}

func TestApplyFirstRunHTTP(t *testing.T) {
	path, cert, key := firstRunFiles(t)
	if err := applyFirstRun(path, "sven", []byte("correct horse"), false, ""); err != nil {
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

// TestApplyFirstRunExisting: a configuration file that is there keeps
// everything but general.https.
func TestApplyFirstRunExisting(t *testing.T) {
	const text = "# mine\ngeneral:\n  listen: \":1234\"\n  https: false # for now\n  tls_cert_pw: \"\"\n"
	setup := func(text string, https bool) (string, string, error) {
		t.Helper()
		path := filepath.Join(t.TempDir(), config.FileName)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		err := applyFirstRun(path, "sven", []byte("correct horse"), https, "ignored.example")
		b, _ := os.ReadFile(path)
		return path, string(b), err
	}
	path, got, err := setup(text, false)
	if err != nil || got != text {
		t.Errorf("unchanged: %v\n%s", err, got)
	}
	checkAdmin(t, path, "sven", "correct horse")
	if _, got, err := setup(text, true); err != nil || got != strings.Replace(text, "https: false", "https: true", 1) {
		t.Errorf("HTTPS: %v\n%s", err, got)
	}
	// EST has HTTPS in any case.
	path, _, err = setup(text+"  tls_cert: missing.pem\nest:\n  listen: \":9443\"\n", false)
	if err == nil || !strings.Contains(err.Error(), "est.listen") {
		t.Errorf("EST with a broken certificate: %v", err)
	}
	cfg, err := config.Load(path)
	if err != nil || !noAccount(cfg) {
		t.Errorf("a failure ended the first start: %v", err)
	}
}

// TestFirstRun goes through the wizard with a configuration file that has a
// certificate: the wizard uses it already.
func TestFirstRun(t *testing.T) {
	dir := t.TempDir()
	cert, key := writePair(t, dir)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	path := filepath.Join(dir, config.FileName)
	text := fmt.Sprintf("general:\n  listen: %q\n  tls_cert: %q\n  tls_key: %q\n", addr, cert, key)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	var logged syncBuffer
	done := make(chan error, 1)
	go func() { done <- firstRun(t.Context(), path, slog.New(slog.NewTextHandler(&logged, nil))) }()
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true}}
	var res *http.Response
	for range 100 {
		if res, err = c.Get("https://" + addr + "/setup"); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if n := res.TLS.PeerCertificates[0].Subject.CommonName; n == tlscert.SelfCN {
		t.Error("the wizard has the self-issued certificate")
	}
	// The wizard answers a moment before it logs the token.
	for i := 0; i < 250 && !strings.Contains(logged.String(), "setup_token="); i++ {
		time.Sleep(20 * time.Millisecond)
	}
	_, token, _ := strings.Cut(logged.String(), "setup_token=")
	token, _, _ = strings.Cut(token, " ")
	res, err = c.PostForm("https://"+addr+"/setup", url.Values{"token": {strings.Trim(token, "\"")}, "username": {"sven"},
		"password": {"correct horse"}, "password2": {"correct horse"}, "scheme": {"https"}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("%d %s", res.StatusCode, b)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil || !cfg.General.TLS() || cfg.General.TLSCert != cert || noAccount(cfg) {
		t.Errorf("%+v %v", cfg, err)
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
