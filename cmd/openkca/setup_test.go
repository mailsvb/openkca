package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/config"
)

// writePair writes a self-signed certificate and its key as PEM files.
func writePair(t *testing.T, dir string) (string, string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "t"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"localhost"}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, _ := x509.MarshalPKCS8PrivateKey(key)
	cert, keyFile := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), 0o600)
	return cert, keyFile
}

func flags(set ...string) setupFlags {
	f := setupFlags{set: map[string]bool{}}
	for _, s := range set {
		f.set[s] = true
	}
	return f
}

// A new configuration with only a password has the defaults: plain HTTP
// on :9080, CRLs on :9081, the data folder data next to it.
func TestSetupDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	f := flags("password")
	f.password = "serverpass1"
	if changed, err := setupUnattended(path, f); err != nil || !changed {
		t.Fatalf("new file: %v %v", changed, err)
	}
	b, _ := os.ReadFile(path)
	c, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if g := c.General; g.TLS() || g.Listen != ":9080" || c.CRL.ListenAddr() != ":9081" ||
		g.DataDir != filepath.Join(filepath.Dir(path), "data") || len(c.Warnings) != 0 || strings.Contains(string(b), "data_dir") {
		t.Fatalf("defaults: %+v %q %q", g, c.CRL.ListenAddr(), c.Warnings)
	}
}

func TestSetupUnattended(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "conf", "config.yaml")
	load := func() *config.Config {
		t.Helper()
		c, err := config.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	if _, err := setupUnattended(path, flags("https")); err == nil || !strings.Contains(err.Error(), "no password") {
		t.Fatalf("without a password: %v", err)
	}
	f := flags("https", "port", "crl-port", "password")
	f.https, f.port, f.crlPort, f.password = false, 8080, 0, "short"
	if _, err := setupUnattended(path, f); err == nil || !strings.Contains(err.Error(), "8 characters") {
		t.Fatalf("short password: %v", err)
	}
	f.password = "serverpass1"
	if changed, err := setupUnattended(path, f); err != nil || !changed {
		t.Fatalf("new file: %v %v", changed, err)
	}
	c := load()
	if g := c.General; g.TLS() || g.Listen != ":8080" || c.CRL.ListenAddr() != "" {
		t.Fatalf("new file: %+v %q", g, c.CRL.ListenAddr())
	}
	checkAdmin(t, path, "admin", "serverpass1")

	cert, key := writePair(t, dir)
	f = flags("https", "tls-cert", "tls-key", "copy-tls", "crl-port")
	f.https, f.tlsCert, f.tlsKey, f.copyTLS, f.crlPort = true, cert, key, true, 8080
	if _, err := setupUnattended(path, f); err == nil || !strings.Contains(err.Error(), "different ports") {
		t.Fatalf("same ports: %v", err)
	}
	f.crlPort = 9080
	if changed, err := setupUnattended(path, f); err != nil || !changed {
		t.Fatalf("TLS: %v %v", changed, err)
	}
	c = load()
	if g := c.General; !g.TLS() || g.TLSCert != filepath.Join(dir, "conf", "tls.crt") || g.TLSKey != filepath.Join(dir, "conf", "tls.key") ||
		c.CRL.ListenAddr() != ":9080" {
		t.Fatalf("TLS: %+v %q", g, c.CRL.ListenAddr())
	}
	checkAdmin(t, path, "admin", "serverpass1")
	if changed, err := setupUnattended(path, f); err != nil || changed {
		t.Fatalf("again: %v %v", changed, err)
	}

	// tls_ca of another certificate does not stay behind unnoticed.
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	withCA, err := config.SetValues(b, []config.Edit{{Section: "general", Key: "tls_ca", Value: cert}})
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(path, withCA, 0o600)
	f = flags("tls-cert", "tls-key")
	if _, err := setupUnattended(path, f); err == nil || !strings.Contains(err.Error(), "tls_cert is missing") {
		t.Errorf("self-issued with tls_ca: %v", err)
	}
	os.WriteFile(path, b, 0o600)

	f = flags("tls-cert", "tls-key")
	f.tlsCert, f.tlsKey = cert, cert
	if _, err := setupUnattended(path, f); err == nil {
		t.Fatal("certificate as key accepted")
	}
	f.tlsCert, f.tlsKey = "", ""
	if _, err := setupUnattended(path, f); err != nil || load().General.TLSCert != "" {
		t.Fatalf("back to self-issued: %v", err)
	}
}

// TestAskTLS: Enter keeps the certificate that is configured, whatever
// protects it.
func TestAskTLS(t *testing.T) {
	cert, key := writePair(t, t.TempDir())
	for name, tt := range map[string]struct{ in, cert, key, wantCert, wantKey string }{
		"keep":        {"\n", "web.p12", "", "web.p12", ""},
		"self-issued": {"-\n", "web.p12", "", "", ""},
		"new":         {cert + "\n" + key + "\n", "web.p12", "", cert, key},
		"wrong first": {cert + "\n" + cert + "\n" + cert + "\n" + key + "\n", "", "", cert, key},
	} {
		if c, k, err := askTLS(bufio.NewReader(strings.NewReader(tt.in)), tt.cert, tt.key); err != nil || c != tt.wantCert || k != tt.wantKey {
			t.Errorf("%s: %q %q %v", name, c, k, err)
		}
	}
}
