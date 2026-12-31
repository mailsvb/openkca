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
	"github.com/mailsvb/openkca/internal/tlscert"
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

// applyFirstRun writes the administrator's account and the configuration
// file at path, an absolute path, with the wizard's answers and the default
// ports. In a file that is there already only general.https changes, and
// only when it has to. Plain HTTP removes the self-issued certificate the
// wizard was served with.
func applyFirstRun(path, username string, pw []byte, https bool, rpID string) error {
	cur, err := loadCurrent(path)
	if err != nil {
		return err
	}
	if cur.accounts.Exists() {
		return errors.New("there is an administrator account already")
	}
	next := cur.values
	next.HTTPS = https
	if cur.b == nil {
		next.RPID = rpID
	} else {
		cfg, err := config.Load(path)
		if err != nil {
			return err
		}
		if cfg.EST.Listen != "" {
			if r := tlscert.Check(cfg.General); r.Err != nil {
				return fmt.Errorf("est.listen needs a certificate for HTTPS, too: %w", r.Err)
			}
		}
		if https != cur.values.HTTPS {
			// The account is written first and ends the first start.
			f, err := os.OpenFile(path, os.O_WRONLY, 0)
			if err != nil {
				return fmt.Errorf("general.https cannot be set to %t: %w", https, withAdminHint(err))
			}
			f.Close()
		}
	}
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

// firstRun serves the setup wizard of the first start over HTTPS until it
// has written the administrator's account, and the configuration file at path
// if there is none, or ctx ends. It uses the port and the certificate of the
// configuration as far as they are there and valid, else the default port and
// the self-issued certificate. The one-time token the wizard asks for goes to
// stderr and the log.
func firstRun(ctx context.Context, path string, log *slog.Logger) error {
	path, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	listen, dataDir := config.DefaultListen, filepath.Join(filepath.Dir(path), config.DataDirName)
	// read is the configuration as it is now: someone may be correcting it.
	read := func() (*config.Config, error) {
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return config.Load(path)
	}
	cfg, err := read()
	if err != nil {
		return err
	}
	var g config.General // the self-issued certificate
	what := "There is no configuration file " + path + " yet."
	if cfg != nil {
		listen, what = cfg.General.Listen, "There is no administrator account yet."
		if r := tlscert.Check(cfg.General); r.Valid() {
			g = cfg.General
		} else {
			for _, err := range append([]error{r.Err}, r.Faults...) {
				if err != nil {
					log.Warn("HTTPS cannot be chosen in the setup wizard", "reason", err)
				}
			}
		}
	}
	certs, err := tlscert.New(dataDir, g)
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
		State: func() web.WizardState {
			cfg, err := read()
			if err != nil || cfg == nil {
				return web.WizardState{Exists: err != nil, Certs: tlscert.Result{Err: err}}
			}
			return web.WizardState{Exists: true, HTTPS: cfg.General.HTTPS, Certs: tlscert.Check(cfg.General)}
		},
		Apply: func(username string, pw []byte, https bool, rpID string) error {
			return applyFirstRun(path, username, pw, https, rpID)
		}})
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", listen)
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

	host, port, _ := net.SplitHostPort(listen)
	if ip := net.ParseIP(host); host == "" || ip != nil && ip.IsUnspecified() {
		host = "localhost"
	}
	local, note := "https://"+net.JoinHostPort(host, port)+"/", "the certificate is self-issued"
	if !g.Certificate().Empty() {
		note = "with the configured certificate"
	}
	fmt.Fprintf(os.Stderr, "\n%s\n"+
		"Finish the first start in the browser: open %s\n"+
		"(from another machine: https://<this host>:%s/; %s)\n"+
		"and enter this one-time setup token:\n\n  %s\n\n", what, local, port, note, token)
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
