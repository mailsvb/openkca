//go:build unix

package main

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/audit"
	"github.com/mailsvb/openkca/internal/auth"
	"github.com/mailsvb/openkca/internal/config"
	"github.com/mailsvb/openkca/internal/publish"
	"github.com/mailsvb/openkca/internal/store"
	"github.com/mailsvb/openkca/internal/tlscert"
	"github.com/mailsvb/openkca/internal/vault"
	"github.com/mailsvb/openkca/internal/web"
)

// freeAddr is an address of this machine nothing listens on.
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// server is "openkca serve", run by a test in its own process.
type server struct {
	t    *testing.T
	done chan error
	log  syncBuffer
}

// startServer runs the server with the configuration file and returns once
// url answers.
func startServer(t *testing.T, path, url string) *server {
	t.Helper()
	s := &server{t: t, done: make(chan error, 1)}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	read := make(chan struct{})
	go func() { io.Copy(&s.log, r); close(read) }()
	old, oldLog := os.Stderr, slog.Default()
	os.Stderr = w
	go func() { s.done <- command([]string{"--config", path}) }()
	t.Cleanup(func() {
		os.Stderr = old
		slog.SetDefault(oldLog)
		w.Close()
		<-read
		r.Close()
	})
	for end := time.Now().Add(30 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if res, err := client.Get(url); err == nil {
			res.Body.Close()
			return s
		}
		select {
		case err := <-s.done:
			t.Fatalf("the server ended: %v\n%s", err, s.log.String())
		default:
		}
		if time.Now().After(end) {
			t.Fatalf("the server does not answer:\n%s", s.log.String())
		}
	}
}

// stop ends the server as systemd does.
func (s *server) stop() {
	s.t.Helper()
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		s.t.Fatal(err)
	}
	select {
	case err := <-s.done:
		if err != nil {
			s.t.Errorf("stopped with %v", err)
		}
	case <-time.After(30 * time.Second):
		s.t.Fatalf("the server does not stop:\n%s", s.log.String())
	}
}

// wants checks that the log has each text, which may take a moment to get
// through the pipe.
func (s *server) wants(texts ...string) {
	s.t.Helper()
	for _, w := range texts {
		for end := time.Now().Add(10 * time.Second); !strings.Contains(s.log.String(), w); time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				s.t.Errorf("no %q in the log:\n%s", w, s.log.String())
				break
			}
		}
	}
}

var client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
	TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}

func get(t *testing.T, url string) (int, string) {
	t.Helper()
	res, err := client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, string(b)
}

func serverEvents(t *testing.T, path string) string {
	t.Helper()
	s, err := audit.OpenServer(t.Context(), filepath.Join(filepath.Dir(path), config.DataDirName, auth.StateDir), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	l, err := s.List(t.Context(), audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range l {
		names = append(names, e.Action)
	}
	return strings.Join(names, " ")
}

// TestServe runs the server with all it can have, over HTTPS.
func TestServe(t *testing.T) {
	syslog, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer syslog.Close()
	ui, crl, est := freeAddr(t), freeAddr(t), freeAddr(t)
	path := writeHealthConfig(t, fmt.Sprintf(`  listen: %q
  https: true
  data_dir: somewhere
crl:
  listen: %q
  base_urls: ["http://pki.example.org"]
est:
  listen: %q
audit:
  syslog: "udp://%s"
databases:
  - name: Lab
    path: lab.okca
    password: password1
  - name: Broken
    path: broken.okca
    password: password1
`, ui, crl, est, syslog.LocalAddr()))
	os.Chmod(path, 0o644)
	data := filepath.Join(filepath.Dir(path), config.DataDirName)
	st, err := store.New(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Create(t.Context(), "lab", []byte("password1"), vault.Default); err != nil {
		t.Fatal(err)
	}
	const id = "1111aaaa-2222-4333-8444-55555555bbbb"
	folder := filepath.Join(data, "ca", "lab", id)
	cert, _ := writePair(t, t.TempDir())
	b, _ := os.ReadFile(cert)
	p, _ := pem.Decode(b)
	os.MkdirAll(folder, 0o700)
	os.WriteFile(filepath.Join(folder, publish.CertFile), p.Bytes, 0o644)

	s := startServer(t, path, "https://"+ui+web.HealthPath)
	if err := healthcheck([]string{"--config", path}); err != nil {
		t.Errorf("health check: %v", err)
	}
	if st, b := get(t, "https://"+ui+"/login"); st != http.StatusOK || !strings.Contains(b, `name="username"`) {
		t.Errorf("web UI: %d", st)
	}
	if st, b := get(t, "http://"+crl+"/"+id+".crt"); st != http.StatusOK || b != string(p.Bytes) {
		t.Errorf("CA certificate: %d", st)
	}
	if st, b := get(t, "http://"+crl+"/ocsp"); st == http.StatusNotFound {
		t.Errorf("OCSP: %d %s", st, b)
	}
	if st, _ := get(t, "https://"+est+"/login"); st != http.StatusNotFound {
		t.Errorf("the EST server has the web UI: %d", st)
	}
	s.wants("general.data_dir is no longer used", "readable by others", "sending audit events to syslog", "OpenKCA listening",
		"databases=2 background=1 background_failed=1", "scheme=https", "serving EST over HTTPS")
	s.stop()
	s.wants("shutting down")
	if got := serverEvents(t, path); got != "server.stop server.start" && got != "server.start server.stop" {
		t.Errorf("audit log: %s", got)
	}
	var sent strings.Builder
	buf := make([]byte, 4096)
	syslog.SetReadDeadline(time.Now().Add(10 * time.Second))
	for !strings.Contains(sent.String(), "server.stop") {
		n, _, err := syslog.ReadFrom(buf)
		if err != nil {
			t.Errorf("syslog: %v after %s", err, sent.String())
			break
		}
		sent.Write(buf[:n])
	}
	if !strings.Contains(sent.String(), "server.start") {
		t.Errorf("syslog has %s", sent.String())
	}
	for _, addr := range []string{ui, crl, est} {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			t.Errorf("something still listens on %s", addr)
		}
	}
}

// TestServeHTTP: behind a TLS proxy, without a CRL server, updated from a
// version with a server password.
func TestServeHTTP(t *testing.T) {
	path, hash := oldConfig(t, "serverpass1")
	ui := freeAddr(t)
	text := "general:\n  listen: \"" + ui + "\"\n  password_hash: \"" + hash + "\"\n  https: false\ncrl:\n  listen: \"\"\n"
	os.WriteFile(path, []byte(text), 0o600)
	s := startServer(t, path, "http://"+ui+web.HealthPath)
	s.wants("the server password is now the password of the administrator account", "without general.trusted_proxies", "scheme=http")
	checkAdmin(t, path, "admin", "serverpass1")

	// The audit log breaks while the server runs: it stops all the same.
	db, err := sql.Open("sqlite", filepath.Join(filepath.Dir(path), config.DataDirName, auth.StateDir, audit.ServerFile))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("DROP TABLE audit"); err != nil {
		t.Fatal(err)
	}
	s.stop()
	s.wants("writing the server's audit log failed")
}

// TestServeErrors: what keeps the server from starting, and that it says so.
func TestServeErrors(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	used := ln.Addr().String()
	stateFile := func(name, text string) func(string) {
		return func(data string) {
			os.Remove(filepath.Join(data, auth.StateDir, name))
			if text == "" {
				os.Mkdir(filepath.Join(data, auth.StateDir, name), 0o700)
				return
			}
			os.WriteFile(filepath.Join(data, auth.StateDir, name), []byte(text), 0o600)
		}
	}
	const noCRL = "crl:\n  listen: \"\"\n"
	for name, tt := range map[string]struct {
		general, more string
		prepare       func(data string)
		want          string
	}{
		"web UI, HTTP":       {"  listen: \"" + used + "\"\n", noCRL, nil, "address already in use"},
		"web UI, HTTPS":      {"  listen: \"" + used + "\"\n  https: true\n", "crl:\n  listen: \"" + freeAddr(t) + "\"\nest:\n  listen: \"" + freeAddr(t) + "\"\n", nil, "address already in use"},
		"CRL server":         {"", "crl:\n  listen: \"" + used + "\"\n", nil, "CRL server: "},
		"EST server":         {"", noCRL + "est:\n  listen: \"" + used + "\"\n", nil, "EST server: "},
		"certificate":        {"  https: true\n  tls_cert: none.pem\n  tls_key: none.pem\n", noCRL, nil, "the certificate for HTTPS"},
		"syslog CA":          {"", noCRL + "audit:\n  syslog: \"tls://127.0.0.1:6514\"\n  syslog_ca: none.pem\n", nil, "audit.syslog"},
		"setting":            {"  color: red\n", "", nil, "color"},
		"accounts":           {"", noCRL, stateFile(auth.UsersFile, "{"), "the administrator's account"},
		"audit log":          {"", noCRL, stateFile(audit.ServerFile, ""), "the server's audit log"},
		"audit log's tables": {"", noCRL, func(data string) { brokenAudit(t, data) }, "the server's audit log"},
		"databases": {"", noCRL + "databases:\n  - name: Lab\n    path: sub/lab.okca\n", func(data string) {
			os.WriteFile(filepath.Join(data, "lab.okca"), nil, 0o600)
		}, "has the same name as"},
		"data folder": {"", noCRL, func(data string) {
			os.Rename(data, data+".old")
			os.WriteFile(data, nil, 0o600)
		}, config.DataDirName},
	} {
		t.Run(name, func(t *testing.T) {
			general := tt.general
			if !strings.Contains(general, "listen:") {
				general += "  listen: \"" + freeAddr(t) + "\"\n"
			}
			path := writeHealthConfig(t, general+tt.more)
			if tt.prepare != nil {
				tt.prepare(filepath.Join(filepath.Dir(path), config.DataDirName))
			}
			old := slog.Default()
			defer slog.SetDefault(old)
			wantError(t, name, command([]string{"serve", "--config", path}), tt.want)
		})
	}
}

// brokenAudit makes an audit log that opens but takes no entries.
func brokenAudit(t *testing.T, data string) {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(data, auth.StateDir, audit.ServerFile))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("PRAGMA user_version = 1"); err != nil {
		t.Fatal(err)
	}
}

// TestPrepareAndStop: a configuration that changed since it was looked at,
// and a stop while the databases open.
func TestPrepareAndStop(t *testing.T) {
	if _, err := prepare(filepath.Join(t.TempDir(), "none.yaml"), discard); err == nil {
		t.Error("prepared nothing")
	}
	path := writeHealthConfig(t, "  listen: \""+freeAddr(t)+"\"\ncrl:\n  listen: \"\"\ndatabases:\n  - name: Lab\n    path: lab.okca\n    password: x\n")
	cfg, err := prepare(path, discard)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	old := slog.Default()
	defer slog.SetDefault(old)
	// Said before the databases open.
	slog.SetDefault(slog.New(onLog{"cannot be opened", stop}))
	if err := run(ctx, cfg, discard); err != nil {
		t.Errorf("stopped while starting: %v", err)
	}
	if ctx.Err() == nil {
		t.Error("it was not stopped")
	}
	if got := serverEvents(t, path); !strings.Contains(got, "server.stop") {
		t.Errorf("audit log: %s", got)
	}

	cfg.General.DataDir = path // a file
	if err := run(t.Context(), cfg, discard); err == nil {
		t.Error("a file served as data folder")
	}
}

// onLog is a log that calls do at a message.
type onLog struct {
	message string
	do      func()
}

func (h onLog) Enabled(context.Context, slog.Level) bool { return true }
func (h onLog) Handle(_ context.Context, r slog.Record) error {
	if strings.Contains(r.Message, h.message) {
		h.do()
	}
	return nil
}
func (h onLog) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h onLog) WithGroup(string) slog.Handler      { return h }

var tokenRE = regexp.MustCompile(`setup_token=(\S+)`)

// TestServeFirstStart: the wizard of "openkca serve", with a certificate
// that cannot be used, and the server after it on the same port.
func TestServeFirstStart(t *testing.T) {
	addr := freeAddr(t)
	_, port, _ := net.SplitHostPort(addr)
	path := filepath.Join(t.TempDir(), config.FileName)
	text := "general:\n  listen: \":" + port + "\"\n  https: false\n  tls_cert: none.pem\n  tls_key: none.pem\ncrl:\n  listen: \"\"\n"
	os.WriteFile(path, []byte(text), 0o600)

	// Stopped before anybody has finished it.
	s := startServer(t, path, "https://"+addr+"/setup")
	s.wants("open https://localhost:"+port+"/", "HTTPS cannot be chosen in the setup wizard")
	s.stop()
	if cfg, err := config.Load(path); err != nil || !noAccount(cfg) {
		t.Fatalf("there is an account: %v", err)
	}

	s = startServer(t, path, "https://"+addr+"/setup")
	// The file is being edited.
	os.WriteFile(path, []byte("general: [\n"), 0o600)
	s.wants("setup_token=")
	m := tokenRE.FindStringSubmatch(s.log.String())
	if m == nil {
		t.Fatalf("no token:\n%s", s.log.String())
	}
	// What is wrong is only for those with the token.
	if st, b := get(t, "https://"+addr+"/setup"); st != http.StatusOK || !strings.Contains(b, "setup-faults") || strings.Contains(b, path) {
		t.Errorf("a broken file, without the token: %d", st)
	}
	if st, b := get(t, "https://"+addr+"/setup?token="+m[1]); st != http.StatusOK || !strings.Contains(b, path) {
		t.Errorf("a broken file: %d", st)
	}
	os.WriteFile(path, []byte(text), 0o600)
	res, err := client.PostForm("https://"+addr+"/setup", url.Values{"token": {m[1]}, "username": {"sven"},
		"password": {"correct horse"}, "password2": {"correct horse"}, "scheme": {"http"}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("%d %s", res.StatusCode, b)
	}
	for range 500 {
		if res, err = client.Get("http://" + addr + "/login"); err == nil && res.StatusCode == http.StatusOK {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("no server after the wizard: %v\n%s", err, s.log.String())
	}
	res.Body.Close()
	checkAdmin(t, path, "sven", "correct horse")
	s.stop()
}

// TestServeWithoutFile: the very first start has only the defaults.
func TestServeWithoutFile(t *testing.T) {
	_, port, _ := net.SplitHostPort(config.DefaultListen)
	ln, err := net.Listen("tcp", config.DefaultListen)
	if err != nil {
		t.Skip("the default port is in use:", err)
	}
	path := filepath.Join(t.TempDir(), "new", config.FileName)
	old := slog.Default()
	defer slog.SetDefault(old)
	wantError(t, "port in use", command([]string{"serve", "--config", path}), "setup wizard: ")
	ln.Close()
	s := startServer(t, path, "https://127.0.0.1:"+port+"/setup")
	s.wants("There is no configuration file " + path)
	s.stop()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("a configuration without the wizard: %v", err)
	}
}

// TestFirstRunSlowBrowser: a request that does not end does not keep the
// wizard open.
func TestFirstRunSlowBrowser(t *testing.T) {
	addr := freeAddr(t)
	path := filepath.Join(t.TempDir(), config.FileName)
	os.WriteFile(path, []byte("general:\n  listen: \""+addr+"\"\n"), 0o600)
	var logged syncBuffer
	done := make(chan error, 1)
	go func() { done <- firstRun(t.Context(), path, slog.New(slog.NewTextHandler(&logged, nil))) }()
	for range 500 {
		if res, err := client.Get("https://" + addr + "/setup"); err == nil {
			res.Body.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	slow, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer slow.Close()
	fmt.Fprintf(slow, "POST /setup HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 100\r\n\r\ntoken=")
	time.Sleep(200 * time.Millisecond) // until it is being read
	for range 500 {
		if strings.Contains(logged.String(), "setup_token=") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	token := tokenRE.FindStringSubmatch(logged.String())[1]
	res, err := client.PostForm("https://"+addr+"/setup", url.Values{"token": {token}, "username": {"sven"},
		"password": {"correct horse"}, "password2": {"correct horse"}, "scheme": {"http"}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(20 * time.Second):
		t.Error("the wizard waits for the slow browser")
	}
	checkAdmin(t, path, "sven", "correct horse")
}

func TestFirstRunErrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, config.FileName)
	write := func(text string) { os.WriteFile(path, []byte(text), 0o600) }
	write("nonsense: 1\n")
	wantError(t, "broken file", firstRun(t.Context(), path, discard), "nonsense")
	write("")
	os.WriteFile(filepath.Join(dir, config.DataDirName), nil, 0o600)
	wantError(t, "a file as data folder", firstRun(t.Context(), path, discard), config.DataDirName)
	wantError(t, "a file as folder", canWrite(filepath.Join(path, "x")), "not a directory")
	os.Remove(filepath.Join(dir, config.DataDirName))

	pw := []byte("correct horse")
	os.Remove(path)
	wantError(t, "rp_id", applyFirstRun(path, "sven", pw, true, "not a name"), "would not be valid")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("wrote a configuration that is not valid")
	}
	// The self-issued certificate cannot be removed.
	if _, err := tlscert.New(filepath.Join(dir, config.DataDirName), config.General{}); err != nil {
		t.Fatal(err)
	}
	_, key := selfIssuedFiles(path)
	os.Remove(key)
	os.MkdirAll(filepath.Join(key, "x"), 0o700)
	if err := applyFirstRun(path, "sven", pw, false, ""); err == nil || !strings.Contains(err.Error(), "tls.key") {
		t.Errorf("the key cannot be removed: %v", err)
	}
}
