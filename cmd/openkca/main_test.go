package main

import (
	"errors"
	"flag"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/mailsvb/openkca/internal/auth"
	"github.com/mailsvb/openkca/internal/config"
	"github.com/mailsvb/openkca/internal/store"
)

var discard = slog.New(slog.DiscardHandler)

// runMain makes the test binary the openkca command.
const runMain = "OPENKCA_TEST_MAIN"

func TestMain(m *testing.M) {
	if os.Getenv(runMain) != "" {
		main()
		return
	}
	os.Exit(m.Run())
}

// notRoot skips a test that needs file modes to stop it.
func notRoot(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("file modes do not stop Windows or root")
	}
}

// withStdin makes stdin a pipe with this text.
func withStdin(t *testing.T, text string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(w, text)
	w.Close()
	old := os.Stdin
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = old; r.Close() })
}

// TestCommand runs the program itself: what it prints and its exit status.
func TestCommand(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		args        []string
		out, errOut string
		status      int
	}{
		{[]string{"version"}, "openkca dev\n", "", 0},
		{[]string{"--version"}, "openkca dev\n", "", 0},
		{[]string{"-version"}, "openkca dev\n", "", 0},
		{[]string{"restart"}, "", "openkca: unknown command \"restart\" (use serve, setup, set-password, healthcheck or version)\n", 1},
		{[]string{"healthcheck", "--config", "no/such/folder.yaml", "now"}, "", "openkca: unexpected argument \"now\": all settings are in the configuration file\n", 1},
		{[]string{"serve", "--port", "1"}, "", "flag provided but not defined: -port", 2},
		{[]string{"--port", "1"}, "", "Usage of serve:", 2},
	} {
		c := exec.Command(exe, tt.args...)
		c.Env = append(os.Environ(), runMain+"=1", "GOCOVERDIR="+t.TempDir()) // else -cover writes to stderr
		var out, errOut strings.Builder
		c.Stdout, c.Stderr = &out, &errOut
		err := c.Run()
		var exit *exec.ExitError
		if err != nil && !errors.As(err, &exit) {
			t.Fatal(err)
		}
		if s := c.ProcessState.ExitCode(); s != tt.status || out.String() != tt.out || !strings.Contains(errOut.String(), tt.errOut) ||
			tt.errOut == "" && errOut.Len() > 0 {
			t.Errorf("%q: status %d\n%s%s", tt.args, s, out.String(), errOut.String())
		}
	}

	// The same in this process.
	old := os.Args
	defer func() { os.Args = old }()
	os.Args = []string{"openkca", "version"}
	main()
	wantError(t, "unknown command", command([]string{"restart"}), `unknown command "restart"`)
	for _, cmd := range []string{"serve", "setup", "healthcheck"} {
		wantError(t, cmd, command([]string{cmd, "now"}), `unexpected argument "now"`)
	}
}

// wantError checks that err says what is wrong.
func wantError(t *testing.T, what string, err error, text string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), text) {
		t.Errorf("%s: %v, want %q", what, err, text)
	}
}

func TestConfigPath(t *testing.T) {
	want, err := config.DefaultPath()
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		args []string
		want string
	}{{nil, want}, {[]string{"-config", "x.yaml"}, "x.yaml"}, {[]string{"--config=y.yaml"}, "y.yaml"}} {
		if p, err := configPath(flag.NewFlagSet("", flag.ContinueOnError), tt.args); err != nil || p != tt.want {
			t.Errorf("%q: %q %v, want %q", tt.args, p, err, tt.want)
		}
	}
}

// TestConfiguredSecret: a database that does not open is tried again with
// what the configuration says by then.
func TestConfiguredSecret(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, config.FileName)
	write := func(text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	st, err := store.New(filepath.Join(dir, config.DataDirName))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Configure(t.Context(), []store.Configured{{Label: "Lab", Path: filepath.Join(st.Dir, "lab.okca")}}); err != nil {
		t.Fatal(err)
	}
	secret := configuredSecret(path, st)
	const db = "databases:\n  - name: Lab\n    path: lab.okca\n    password: "
	write(db + "wrong\n")
	if b, err := secret("lab"); err != nil || string(b) != "wrong" {
		t.Errorf("%q %v", b, err)
	}
	write(db + "corrected\n")
	if b, err := secret("lab"); err != nil || string(b) != "corrected" {
		t.Errorf("%q %v", b, err)
	}
	if b, err := secret("other"); err != nil || b != nil {
		t.Errorf("a database that is not configured: %q %v", b, err)
	}
	write("general:\n  https: false\n")
	if b, err := secret("lab"); err != nil || b != nil {
		t.Errorf("taken out: %q %v", b, err)
	}
	write("nonsense: 1\n")
	if _, err := secret("lab"); err == nil {
		t.Error("read a broken configuration")
	}
}

// TestSetupErrors: what setup refuses, and that it changes nothing then.
func TestSetupErrors(t *testing.T) {
	dir := t.TempDir()
	cert, key := writePair(t, dir)
	for name, tt := range map[string]struct {
		config string
		args   []string
		want   string
	}{
		"port":            {"", []string{"-port", "0"}, "-port must be from 1 to 65535"},
		"large port":      {"", []string{"-port", "65536"}, "-port must be from 1 to 65535"},
		"CRL port":        {"", []string{"-crl-port", "-1"}, "-crl-port must be from 0 (off) to 65535"},
		"address":         {"general:\n  listen: nonsense\n", []string{"-port", "1234"}, `listen address "nonsense"`},
		"CRL address":     {"crl:\n  listen: nonsense\n", []string{"-crl-port", "1234"}, `listen address "nonsense"`},
		"only a cert":     {"", []string{"-https", "-tls-cert", cert}, "-tls-cert and -tls-key go together"},
		"only a key":      {"", []string{"-https", "-tls-key", key}, "-tls-cert and -tls-key go together"},
		"no such cert":    {"", []string{"-https", "-tls-cert", cert + "x", "-tls-key", key}, "no TLS certificate and key"},
		"username":        {"", []string{"-username", "a b"}, "the username must have"},
		"password":        {"", []string{"-password", "short"}, "at least 8 characters"},
		"broken file":     {"general: [\n", []string{"-port", "1234"}, config.FileName},
		"flow style":      {"general: {https: false}\n", []string{"-port", "1234"}, config.FileName},
		"unknown setting": {"general:\n  color: red\n", []string{"-port", "1234"}, "color"},
	} {
		path := writeHealthConfig(t, "  https: false\n")
		text := tt.config
		if text == "" {
			text = "general:\n  https: false\n"
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		wantError(t, name, command(append([]string{"setup", "-config", path}, tt.args...)), tt.want)
		if b, _ := os.ReadFile(path); string(b) != text {
			t.Errorf("%s: the configuration is now\n%s", name, b)
		}
		checkAdmin(t, path, "admin", "serverpass1")
	}

	// The password_hash cannot be taken out of this one.
	path, hash := oldConfig(t, "serverpass1")
	text := "general: {password_hash: \"" + hash + "\"}\n"
	os.WriteFile(path, []byte(text), 0o600)
	wantError(t, "old password", command([]string{"setup", "-config", path, "-password", "serverpass2"}), config.FileName)
	if b, _ := os.ReadFile(path); string(b) != text {
		t.Errorf("the configuration is now\n%s", b)
	}

	path = writeHealthConfig(t, "  https: false\n")
	if err := command([]string{"setup", "-config", path, "-tls-cert", cert, "-tls-key", key, "-port", "1234"}); err != nil {
		t.Fatal(err)
	}
	if c, err := config.Load(path); err != nil || c.General.TLSCert != "" || c.General.Listen != ":1234" {
		t.Errorf("a certificate without HTTPS: %v %+v", err, c)
	}
	// A username only one user can have.
	accounts, err := auth.OpenUsers(filepath.Join(filepath.Dir(path), config.DataDirName))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := accounts.Add("anna"); err != nil {
		t.Fatal(err)
	}
	err = command([]string{"setup", "-config", path, "-username", "Anna"})
	if !errors.Is(err, auth.ErrUsernameTaken) {
		t.Errorf("anna's username: %v", err)
	}
	checkAdmin(t, path, "admin", "serverpass1")

	// A file where the accounts should be, a folder where the configuration is.
	users := filepath.Join(filepath.Dir(path), config.DataDirName, auth.StateDir, auth.UsersFile)
	good, _ := os.ReadFile(users)
	os.WriteFile(users, []byte("{"), 0o600)
	wantError(t, "broken accounts", command([]string{"setup", "-config", path, "-port", "1"}), auth.UsersFile)
	wantError(t, "broken accounts, first start", applyFirstRun(path, "sven", []byte("serverpass1"), true, ""), auth.UsersFile)
	wantError(t, "broken accounts, questions", command([]string{"set-password", "-config", path}), auth.UsersFile)
	os.WriteFile(users, good, 0o600)
	os.Remove(path)
	os.Mkdir(path, 0o700)
	wantError(t, "a folder", command([]string{"setup", "-config", path, "-port", "1"}), "directory")
}

// TestSetupStdin: the password comes from a pipe, as in scripts.
func TestSetupStdin(t *testing.T) {
	path := filepath.Join(t.TempDir(), config.FileName)
	args := []string{"setup", "-config", path, "-password-stdin"}
	withStdin(t, "")
	wantError(t, "nothing", command(args), "reading the password from stdin")
	withStdin(t, "\n")
	wantError(t, "empty", command(args), "at least 8 characters")
	wantError(t, "questions without a terminal", command(args[:3]), "run it in a terminal")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("wrote a configuration")
	}
	withStdin(t, "serverpass1\r\nnot this\n")
	if err := command(args); err != nil {
		t.Fatal(err)
	}
	checkAdmin(t, path, "admin", "serverpass1")
	withStdin(t, "serverpass2")
	if err := command(args); err != nil {
		t.Fatal(err)
	}
	checkAdmin(t, path, "admin", "serverpass2")
}

// TestSetupCopyTLS: -copy-tls works for a new folder, too, and leaves the
// files in use alone when setup refuses something else.
func TestSetupCopyTLS(t *testing.T) {
	dir := t.TempDir()
	cert, key := writePair(t, dir)
	path := filepath.Join(dir, "new", config.FileName)
	args := []string{"setup", "-config", path, "-https", "-tls-cert", cert, "-tls-key", key, "-copy-tls"}
	if err := command(append(args, "-password", "serverpass1")); err != nil {
		t.Fatalf("new folder: %v", err)
	}
	copied := filepath.Join(dir, "new", copiedCert)
	old, err := os.ReadFile(copied)
	if err != nil {
		t.Fatal(err)
	}
	writePair(t, dir) // another one
	for _, refused := range [][]string{{"-password", "short"}, {"-username", "a b"}} {
		if err := command(append(args, refused...)); err == nil {
			t.Errorf("%q accepted", refused)
		}
		if b, _ := os.ReadFile(copied); string(b) != string(old) {
			t.Fatalf("%q refused, but the certificate is replaced", refused)
		}
	}
	if err := command(args); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(copied); string(b) == string(old) {
		t.Error("the certificate is not replaced")
	}
}

func TestCopyPair(t *testing.T) {
	dir := t.TempDir()
	cert, key := writePair(t, dir)
	if _, _, err := copyPair(dir, cert+"x", key); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("no certificate: %v", err)
	}
	if _, _, err := copyPair(filepath.Join(dir, "none"), cert, key); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("no folder: %v", err)
	}
	// A copy there before may have been readable by others.
	old := filepath.Join(dir, copiedKey)
	os.WriteFile(old, []byte("old"), 0o644)
	if _, _, err := copyPair(dir, cert, key); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(old); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("the key's mode: %v %v", fi.Mode(), err)
	}
	if _, err := askPort(nil, "", "nonsense", ""); err == nil {
		t.Error("asked for the port of no address")
	}
}

// TestFolderWithoutPermission: each command says to use sudo, and leaves what is
// there alone.
func TestFolderWithoutPermission(t *testing.T) {
	notRoot(t)
	dir := t.TempDir()
	ro := func(path string, mode os.FileMode) {
		t.Helper()
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(path, fi.Mode()) })
	}
	closed := filepath.Join(dir, "closed")
	os.Mkdir(closed, 0o700)
	ro(closed, 0o500)
	path := filepath.Join(closed, "new", config.FileName)
	wantError(t, "new folder", command([]string{"setup", "-config", path, "-password", "serverpass1"}), accessHint)
	wantError(t, "first start", command([]string{"serve", "-config", path}), accessHint)
	cert, key := writePair(t, dir)
	copyTLS := []string{"-https", "-tls-cert", cert, "-tls-key", key, "-copy-tls", "-password", "serverpass1"}
	wantError(t, "TLS files, new folder", command(append([]string{"setup", "-config", path}, copyTLS...)), accessHint)
	wantError(t, "TLS files", command(append([]string{"setup", "-config", filepath.Join(closed, config.FileName)}, copyTLS...)), accessHint)
	if err := canWrite(closed); !errors.Is(err, os.ErrPermission) {
		t.Errorf("can write: %v", err)
	}

	// The account cannot be written.
	path = writeHealthConfig(t, "  https: false\n")
	before, _ := os.ReadFile(path)
	state := filepath.Join(filepath.Dir(path), config.DataDirName, auth.StateDir)
	ro(state, 0o500)
	wantError(t, "account", command([]string{"setup", "-config", path, "-password", "serverpass2", "-port", "1234"}), accessHint)
	withStdin(t, "serverpass2\n")
	wantError(t, "set-password", command([]string{"set-password", "-config", path}), accessHint)
	os.Chmod(state, 0o700)
	checkAdmin(t, path, "admin", "serverpass1")
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Errorf("the configuration is now\n%s", after)
	}
	// The configuration cannot be written, or not even read.
	ro(path, 0o400)
	ro(filepath.Dir(path), 0o500)
	wantError(t, "configuration", command([]string{"setup", "-config", path, "-port", "1234"}), accessHint)
	os.RemoveAll(state)
	wantError(t, "HTTPS at the first start", applyFirstRun(path, "sven", []byte("serverpass1"), true, ""), "general.https cannot be set to true")
	os.Chmod(path, 0)
	wantError(t, "unreadable", command([]string{"setup", "-config", path, "-port", "1234"}), accessHint)
	wantError(t, "unreadable for the server", command([]string{"serve", "-config", path}), accessHint)

	// The old server password cannot become an account.
	path, _ = oldConfig(t, "serverpass1")
	ro(filepath.Dir(path), 0o500)
	if _, _, err := start(t, path); !errors.Is(err, os.ErrPermission) {
		t.Errorf("old password: %v", err)
	}
}

// TestKeepPasswordHash: the old server password is used once; the line in the
// file stays when it cannot be taken out.
func TestKeepPasswordHash(t *testing.T) {
	path, hash := oldConfig(t, "serverpass1")
	os.WriteFile(path, []byte("general:\n  <<: {password_hash: \""+hash+"\"}\n"), 0o600)
	accounts, log, err := start(t, path)
	if err != nil || accounts.Admin().PasswordHash != hash || !strings.Contains(log, "remove it by hand") {
		t.Errorf("merged: %v\n%s", err, log)
	}

	path, hash = oldConfig(t, "serverpass1")
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	os.Remove(path)
	if accounts, err := openAccount(cfg, discard); err != nil || accounts.Admin().PasswordHash != hash {
		t.Errorf("the file is gone: %v", err)
	}
}

func TestHealthcheckErrors(t *testing.T) {
	wantError(t, "configuration", healthcheck([]string{"--config", writeHealthConfig(t, "  color: red\n")}), "color")
	_, err := healthURL(writeHealthConfig(t, "  listen: \":nosuchservice\"\n"))
	var dns *net.DNSError
	if !errors.As(err, &dns) {
		t.Errorf("unknown port: %v", err)
	}
	wantError(t, "URL", checkHealth(t.Context(), "http://[::1"), "missing ']'")
}
