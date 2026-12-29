// Command openkca serves the web UI of a certificate authority. Its settings and the
// databases it keeps open come from a YAML configuration file (package
// config).
//
//	openkca [serve] [--config FILE]   run the server
//	openkca setup [--config FILE]     ask for HTTPS, the ports and the server password
//	openkca set-password              print a server password hash for general.password_hash
//	openkca healthcheck [--config FILE]
//	                                  check that the running server answers (exit status 0 or 1)
//	openkca version                   print the version
//
// The configuration file defaults to config.yaml next to the executable, or
// to the package's (/var/lib/openkca/config.yaml for the rpm and the
// container). On Windows the MSI's service runs "openkca serve" under the
// service control manager.
//
// The first start, without a configuration file in a writable folder,
// serves a setup wizard over HTTPS on :9080 with the self-issued
// certificate. Its URL carries a one-time token and is printed to the
// console and the log. The wizard asks for the server password, HTTPS or
// plain HTTP and the WebAuthn rp_id, writes the default configuration with
// them (CRLs and OCSP on :9081), and the server starts on the same port. Started in
// a terminal with a configuration file without a server password, the
// server asks for the password.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/mailsvb/openkca/internal/audit"
	"github.com/mailsvb/openkca/internal/auth"
	"github.com/mailsvb/openkca/internal/background"
	"github.com/mailsvb/openkca/internal/config"
	"github.com/mailsvb/openkca/internal/i18n"
	"github.com/mailsvb/openkca/internal/ocspserver"
	"github.com/mailsvb/openkca/internal/pubserve"
	"github.com/mailsvb/openkca/internal/store"
	"github.com/mailsvb/openkca/internal/web"
)

// version is set at build time: -ldflags "-X main.version=0.10.0".
var version = "dev"

func main() {
	args := os.Args[1:]
	if ran, err := runAsService(args); ran || err != nil {
		if err != nil {
			fmt.Fprintln(os.Stderr, "openkca:", err)
			os.Exit(1)
		}
		return
	}
	cmd := "serve"
	if len(args) > 0 && (!strings.HasPrefix(args[0], "-") || args[0] == "--version" || args[0] == "-version") {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "serve":
		err = serve(args)
	case "setup":
		err = setup(args)
	case "set-password":
		err = setPassword(args)
	case "healthcheck":
		err = healthcheck(args)
	case "version", "--version", "-version":
		fmt.Println("openkca", version)
	default:
		err = fmt.Errorf("unknown command %q (use serve, setup, set-password, healthcheck or version)", cmd)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "openkca:", err)
		os.Exit(1)
	}
}

func readPassword(prompt string) ([]byte, error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprint(os.Stderr, prompt)
		pw, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		return pw, err
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return nil, err
	}
	return []byte(strings.TrimRight(line, "\r\n")), nil
}

// setPassword reads a new server password and prints its hash as the
// line to put into the general section of the configuration file.
func setPassword(args []string) error {
	fs := flag.NewFlagSet("set-password", flag.ExitOnError)
	fs.Parse(args)
	if fs.NArg() > 0 {
		return errors.New("set-password takes no arguments")
	}
	pw, err := newPassword("New server password: ", false)
	if err != nil {
		return err
	}
	defer clear(pw)
	if stdinIsTerminal() {
		fmt.Fprintln(os.Stderr, "Put this line into the general section of the configuration file:")
	}
	fmt.Printf("  password_hash: %q\n", auth.HashPassword(pw))
	return nil
}

// newPassword reads a new server password, twice on a terminal. With
// optional, an empty answer returns nil.
func newPassword(prompt string, optional bool) ([]byte, error) {
	pw, err := readPassword(prompt)
	if err != nil {
		return nil, err
	}
	if optional && len(pw) == 0 {
		return nil, nil
	}
	if len(pw) < 8 {
		clear(pw)
		return nil, errors.New("the server password must have at least 8 characters")
	}
	if stdinIsTerminal() {
		again, err := readPassword("Repeat: ")
		if err != nil {
			clear(pw)
			return nil, err
		}
		defer clear(again)
		if string(again) != string(pw) {
			clear(pw)
			return nil, errors.New("the passwords do not match")
		}
	}
	return pw, nil
}

// configPath parses the --config flag, the only command line option.
func configPath(fs *flag.FlagSet, args []string) (string, error) {
	file := fs.String("config", "", "configuration file (default: "+config.FileName+" next to the executable)")
	fs.Parse(args)
	if fs.NArg() > 0 {
		return "", fmt.Errorf("unexpected argument %q: all settings are in the configuration file", fs.Arg(0))
	}
	if *file != "" {
		return *file, nil
	}
	return config.DefaultPath()
}

func serve(args []string) error {
	path, err := configPath(flag.NewFlagSet("serve", flag.ExitOnError), args)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	slog.SetDefault(log)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// The first start, without a configuration file, is finished in the
	// browser: the setup wizard writes the file.
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		dir := filepath.Dir(path)
		if err := canWrite(dir); err != nil {
			return fmt.Errorf("there is no configuration file %s and it cannot be written: %w", path, withAdminHint(err))
		}
		if err := firstRun(ctx, path, log); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
	}
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	if cfg.General.PasswordHash == "" && stdinIsTerminal() {
		fmt.Fprintf(os.Stderr, "%s has no server password yet.\n", cfg.File)
		if _, err := firstSetup(cfg.File); err != nil {
			return err
		}
	}
	if cfg, err = prepare(cfg.File, log); err != nil {
		return err
	}
	return run(ctx, cfg, log)
}

// prepare loads the configuration at path and checks that it can be served.
func prepare(path string, log *slog.Logger) (*config.Config, error) {
	cfg, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	for _, w := range cfg.Warnings {
		log.Warn(w)
	}
	if w := cfg.CheckPermissions(); w != "" {
		log.Warn(w)
	}
	switch h := cfg.General.PasswordHash; {
	case h == "":
		return nil, errors.New("general.password_hash is missing; run \"openkca setup --config " + cfg.File + "\" in a terminal")
	case !auth.ValidHash(h):
		return nil, errors.New("general.password_hash is not a hash made by \"openkca set-password\"")
	}
	return cfg, nil
}

// configuredSecret reads a database's password or background secret from the
// configuration file at path as it is now: a database that failed to open is
// tried again with what an administrator corrected meanwhile.
func configuredSecret(path string, st *store.Store) background.SecretFunc {
	return func(name string) ([]byte, error) {
		cfg, err := config.Load(path)
		if err != nil {
			return nil, err
		}
		if c, ok := st.ConfiguredDB(name); ok {
			for _, d := range cfg.Databases {
				if d.Path == c.Path {
					return d.Secret()
				}
			}
		}
		return nil, nil
	}
}

// run serves cfg until ctx ends or a server fails.
func run(ctx context.Context, cfg *config.Config, log *slog.Logger) error {
	g := cfg.General
	st, err := store.New(g.DataDir)
	if err != nil {
		return err
	}
	st.BaseURLs = cfg.CRL.BaseURLs
	// The server's audit log, and a copy of every audit event for syslog.
	var sink audit.Sink
	if cfg.Audit.Syslog != "" {
		sl, err := audit.NewSyslog(cfg.Audit.Syslog, cfg.Audit.SyslogCA, log)
		if err != nil {
			return fmt.Errorf("%s: audit.syslog: %w", cfg.File, err)
		}
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			sl.Close(ctx)
		}()
		sink = sl.Send
		log.Info("sending audit events to syslog", "server", cfg.Audit.Syslog)
	}
	events, err := audit.OpenServer(ctx, filepath.Join(st.Dir, auth.StateDir), sink)
	if err != nil {
		return fmt.Errorf("the server's audit log: %w", err)
	}
	defer events.Close()
	if _, err := events.Record(ctx, audit.Event{Action: "server.start", Detail: "version " + version}); err != nil {
		return fmt.Errorf("the server's audit log: %w", err)
	}
	defer func() {
		if _, err := events.Record(context.Background(), audit.Event{Action: "server.stop"}); err != nil {
			log.Error("writing the server's audit log failed", "action", "server.stop", "err", err)
		}
	}()
	st.OnAudit = sink
	st.OCSP = cfg.CRL.ListenAddr() != ""
	// The CRL alerts follow every newly published CRL at once.
	monitor := &pubserve.Monitor{Dir: st.Dir, Log: log}
	st.OnCRLPublished = monitor.Refresh
	ctx, stop := context.WithCancel(ctx)
	defer stop()

	conf := make([]store.Configured, len(cfg.Databases))
	for i, d := range cfg.Databases {
		conf[i] = store.Configured{Label: d.Name, Path: d.Path, Background: d.Background()}
	}
	names, err := st.Configure(ctx, conf)
	if err != nil {
		return fmt.Errorf("%s: %w", cfg.File, err)
	}
	bg, err := background.Open(ctx, st, names, configuredSecret(cfg.File, st))
	if err != nil {
		if ctx.Err() != nil {
			return nil // stopped while starting
		}
		return err
	}
	defer bg.Close()

	// Without HTTPS a TLS proxy in front of OpenKCA has the certificate.
	var certs *auth.CertManager
	if g.TLS() || cfg.EST.Listen != "" {
		if certs, err = auth.NewCertManager(st.Dir, g.TLSCert, g.TLSKey); err != nil {
			return err
		}
	}
	cat, err := i18n.Load()
	if err != nil {
		return err
	}
	srv, err := web.New(web.Config{Store: st, PasswordHash: g.PasswordHash, Catalog: cat, IdleTimeout: g.IdleTimeout, MaxSession: g.MaxSession,
		NoDeviceBinding: g.NoDeviceBinding(),
		MaxUpload:       g.MaxUploadMB << 20, Logger: log, CRLAlerts: monitor.Alerts, TrustedProxies: g.Proxies,
		WebAuthn:   web.WebAuthnConfig{RPID: g.WebAuthn.RPID, RPName: g.WebAuthn.RPName, Origins: g.WebAuthn.Origins, KeepLocked: g.WebAuthn.KeepLocked()},
		Background: bg, ClientCertHeader: cfg.EST.ClientCertHeader, ACMEBaseURL: cfg.ACME.BaseURL, ConfigFile: cfg.File, Audit: events})
	if err != nil {
		return err
	}
	ran := make(chan struct{})
	go func() { srv.Run(ctx); close(ran) }()
	if certs != nil {
		go certs.Watch(ctx.Done())
	}
	go monitor.Run(ctx, time.Hour)
	bgDone := make(chan struct{})
	go func() { bg.Run(ctx); close(bgDone) }()

	// The plain HTTP server for CRLs, CA certificates and OCSP.
	var pub *http.Server
	errc := make(chan error, 3)
	if addr := cfg.CRL.ListenAddr(); addr != "" {
		pub = pubserve.NewServer(addr, &pubserve.Handler{Dir: st.Dir, Log: log, OCSP: ocspserver.New(bg, log)})
		go func() {
			if err := pub.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
				errc <- fmt.Errorf("CRL server: %w", err)
			}
		}()
		log.Info("publishing CRLs and CA certificates and answering OCSP over HTTP", "addr", addr, "base_urls", strings.Join(cfg.CRL.BaseURLs, " "))
	}

	// The HTTPS server for EST alone, which asks for client certificates
	// (re-enrollment); the handler checks them per connector.
	var estSrv *http.Server
	if addr := cfg.EST.Listen; addr != "" {
		estSrv = &http.Server{Addr: addr, Handler: srv.ESTHandler(), ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout: time.Minute, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10,
			TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: certs.GetCertificate,
				ClientAuth: tls.RequestClientCert}}
		go func() {
			if err := estSrv.ListenAndServeTLS("", ""); !errors.Is(err, http.ErrServerClosed) {
				errc <- fmt.Errorf("EST server: %w", err)
			}
		}()
		log.Info("serving EST over HTTPS", "addr", addr)
	}

	attrs := []any{"version", version, "config", cfg.File, "addr", g.Listen, "data", st.Dir,
		"databases", len(names), "background", len(bg.Databases()), "background_failed", len(bg.Failures())}
	hs := &http.Server{
		Addr:              g.Listen,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       5 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
	}
	if g.TLS() {
		hs.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: certs.GetCertificate}
		go func() { errc <- hs.ListenAndServeTLS("", "") }()
		leaf := certs.Leaf()
		attrs = append(attrs, "scheme", "https", "cert", leaf.Subject.CommonName, "expires", leaf.NotAfter.Format(time.DateOnly))
	} else {
		go func() { errc <- hs.ListenAndServe() }()
		attrs = append(attrs, "scheme", "http", "trusted_proxies", strings.Join(g.TrustedProxies, " "))
		if len(g.Proxies) == 0 {
			log.Warn("serving plain HTTP without general.trusted_proxies: behind a TLS proxy every client has the proxy's address and counts as unencrypted")
		}
	}
	log.Info("OpenKCA listening", attrs...)
	select {
	case err := <-errc:
		stop()
		if pub != nil {
			pub.Close()
		}
		if estSrv != nil {
			estSrv.Close()
		}
		hs.Close()
		<-ran
		<-bgDone
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err = hs.Shutdown(shutdownCtx)
	if pub != nil {
		pub.Shutdown(shutdownCtx)
	}
	if estSrv != nil {
		estSrv.Shutdown(shutdownCtx)
	}
	<-ran // sessions closed
	<-bgDone
	// the background databases close on return
	return err
}
