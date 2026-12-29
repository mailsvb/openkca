package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/mailsvb/openkca/internal/auth"
	"github.com/mailsvb/openkca/internal/config"
	"github.com/mailsvb/openkca/internal/i18n"
	"github.com/mailsvb/openkca/internal/web"
)

// canWrite reports whether a file can be created in dir, creating dir
// (mode 0700) if it is missing.
func canWrite(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".openkca-write-test-*")
	if err != nil {
		return err
	}
	name := f.Name()
	f.Close()
	return os.Remove(name)
}

// selfIssuedFiles are the self-issued certificate and key of the data
// folder next to the configuration file at path.
func selfIssuedFiles(path string) (cert, key string) {
	state := filepath.Join(filepath.Dir(path), config.DataDirName, auth.StateDir)
	return filepath.Join(state, "tls.crt"), filepath.Join(state, "tls.key")
}

// applyFirstRun writes the configuration file at path, an absolute path,
// with the wizard's answers and the default ports, and the administrator's
// account. Plain HTTP removes the
// self-issued certificate the wizard was served with.
func applyFirstRun(path, username string, pw []byte, https bool, rpID string) error {
	cur, err := loadCurrent(path)
	if err != nil {
		return err
	}
	if cur.b != nil {
		return fmt.Errorf("%s exists already", path)
	}
	next := cur.values
	next.HTTPS = https
	next.RPID = rpID
	if _, err := writeSettings(cur, next, admin{username, auth.HashPassword(pw)}); err != nil {
		return err
	}
	if !https {
		cert, key := selfIssuedFiles(path)
		for _, f := range []string{key, cert} {
			if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		fmt.Fprintln(os.Stderr, "Removed the self-issued TLS certificate (plain HTTP).")
	}
	return nil
}

// firstRun serves the setup wizard of the first start over HTTPS on the
// default port, with the self-issued certificate, until it has written the
// configuration file at path or ctx ends. The one-time token the wizard
// asks for goes to stderr and the log.
func firstRun(ctx context.Context, path string, log *slog.Logger) error {
	path, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	certs, err := auth.NewCertManager(filepath.Join(filepath.Dir(path), config.DataDirName), "", "")
	if err != nil {
		return err
	}
	b := make([]byte, 32)
	rand.Read(b)
	token := base64.RawURLEncoding.EncodeToString(b)
	cat, err := i18n.Load()
	if err != nil {
		return err
	}
	wiz, err := web.NewWizard(web.WizardConfig{Catalog: cat, Token: token, Logger: log,
		Apply: func(username string, pw []byte, https bool, rpID string) error {
			return applyFirstRun(path, username, pw, https, rpID)
		}})
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", config.DefaultListen)
	if err != nil {
		return fmt.Errorf("setup wizard: %w", err)
	}
	hs := &http.Server{Handler: wiz, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute,
		IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: certs.GetCertificate},
		// the browser's complaints about the self-issued certificate
		ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelDebug)}
	errc := make(chan error, 1)
	go func() { errc <- hs.ServeTLS(ln, "", "") }()

	_, port, _ := net.SplitHostPort(config.DefaultListen)
	local := "https://localhost:" + port + "/"
	fmt.Fprintf(os.Stderr, "\nThere is no configuration file %s yet.\n"+
		"Finish the first start in the browser: open %s\n"+
		"(from another machine: https://<this host>:%s/; the certificate is self-issued)\n"+
		"and enter this one-time setup token:\n\n  %s\n\n", path, local, port, token)
	log.Info("first start: waiting for the setup in the web UI", "url", local, "setup_token", token, "config", path)

	select {
	case <-wiz.Done():
	case err := <-errc:
		return fmt.Errorf("setup wizard: %w", err)
	case <-ctx.Done():
		hs.Close()
		return ctx.Err()
	}
	// Let the last page reach the browser, then free the port.
	time.Sleep(time.Second)
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := hs.Shutdown(shutdownCtx); err != nil {
		hs.Close()
	}
	<-errc
	return nil
}
