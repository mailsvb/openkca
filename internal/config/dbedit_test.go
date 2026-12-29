package config

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSetDatabasePasswordText(t *testing.T) {
	dataDir := filepath.Join(string(filepath.Separator)+"cfg", DataDirName)
	db := filepath.Join(dataDir, "lab.okca")
	const pw = "okca-bg1:x"
	entry := "  - name: \"lab\"\n    type: \"file\"\n    path: \"lab.okca\"\n    password: \"okca-bg1:x\"\n"
	for _, tc := range []struct {
		name, in, pw, want string
	}{
		{"no section", "general:\n  listen: \":9080\"\n", pw,
			"general:\n  listen: \":9080\"\ndatabases:\n" + entry},
		{"no section, no newline", "general: {}", pw,
			"general: {}\ndatabases:\n" + entry},
		{"empty flow list", "# head\ndatabases: [] # none yet\nest: {}\n", pw,
			"# head\ndatabases: # none yet\n" + entry + "est: {}\n"},
		{"null", "databases:\n\nest: {}\n", pw,
			"databases:\n" + entry + "\nest: {}\n"},
		{"tilde", "databases: ~\n", pw,
			"databases:\n" + entry},
		{"append", "databases:\n- name: Other\n  path: other.okca\n  # its comment\n\n# next\nest: {}\n", pw,
			"databases:\n- name: Other\n  path: other.okca\n- name: \"lab\"\n  type: \"file\"\n  path: \"lab.okca\"\n  password: \"okca-bg1:x\"\n  # its comment\n\n# next\nest: {}\n"},
		{"add key", "databases:\n  - name: Lab   # mine\n    path: ./lab.okca\nest: {}\n", pw,
			"databases:\n  - name: Lab   # mine\n    path: ./lab.okca\n    password: \"okca-bg1:x\"\nest: {}\n"},
		{"replace key", "databases:\n  - name: Lab\n    password: old # legacy\n    path: lab.okca\n", pw,
			"databases:\n  - name: Lab\n    password: \"okca-bg1:x\" # legacy\n    path: lab.okca\n"},
		{"remove key", "databases:\n  - name: Lab\n    password: \"old\"\n    path: lab.okca\n  - name: B\n    path: b.okca\n", "",
			"databases:\n  - name: Lab\n    path: lab.okca\n  - name: B\n    path: b.okca\n"},
		{"remove key on the dash line", "databases:\n  - password: old\n    path: lab.okca\n", "",
			"databases:\n  - password: \"\"\n    path: lab.okca\n"},
		{"remove, not listed", "databases: []\n", "", "databases: []\n"},
		{"remove, no password", "databases:\n  - path: lab.okca\n", "", "databases:\n  - path: lab.okca\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := setDatabasePassword([]byte(tc.in), dataDir, db, "lab", tc.pw)
			if err != nil {
				t.Fatal(err)
			}
			if string(out) != tc.want {
				t.Fatalf("got\n%s\nwant\n%s", out, tc.want)
			}
		})
	}
	for _, in := range []string{"databases: [{path: lab.okca}]\n", "databases:\n  - {path: lab.okca}\n", "databases: x\n"} {
		if _, err := setDatabasePassword([]byte(in), dataDir, db, "lab", pw); err == nil {
			t.Errorf("%q: edited", in)
		}
	}
}

func TestSetDatabasePasswordFile(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, FileName)
	in := "general:\n  password_hash: \"\"\n# the databases\ndatabases: []\n"
	if err := os.WriteFile(file, []byte(in), 0o644); err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(dir, DataDirName, "lab.okca")
	if err := SetDatabasePassword(file, db, "lab", "okca-bg1:secret"); err != nil {
		t.Fatal(err)
	}
	c, err := Load(file)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Databases) != 1 || c.Databases[0].Password != "okca-bg1:secret" || c.Databases[0].Path != db || !c.Databases[0].Background() {
		t.Fatalf("databases = %+v", c.Databases)
	}
	if fi, _ := os.Stat(file); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	if err := SetDatabasePassword(file, db, "lab", ""); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(file)
	if strings.Contains(string(b), "password:") || !strings.Contains(string(b), "# the databases\ndatabases:\n") {
		t.Fatalf("after removal:\n%s", b)
	}
	if c, err := Load(file); err != nil || len(c.Databases) != 1 || c.Databases[0].Background() {
		t.Fatalf("after removal: %+v %v", c, err)
	}
}

// TestPasswordFile: the password may come from a file of its own, which
// OpenKCA does not change.
func TestPasswordFile(t *testing.T) {
	dir, creds := t.TempDir(), t.TempDir()
	write := func(p, text string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(dir, FileName)
	write(file, "databases:\n  - name: Lab\n    path: lab.okca\n    password_file: lab.secret\n"+
		"  - name: Two\n    path: two.okca\n    password_file: ${CREDENTIALS_DIRECTORY}/two\n")
	c, err := Load(file)
	if err != nil {
		t.Fatal(err)
	}
	lab, two := c.Databases[0], c.Databases[1]
	if !lab.Background() || c.HasPasswords() {
		t.Fatalf("databases: %+v", c.Databases)
	}
	if _, err := lab.Secret(); !os.IsNotExist(err) {
		t.Fatalf("missing file: %v", err)
	}
	write(filepath.Join(dir, "lab.secret"), "\n")
	if _, err := lab.Secret(); err == nil {
		t.Fatal("empty file accepted")
	}
	write(filepath.Join(dir, "lab.secret"), " pass word \r\n")
	if b, err := lab.Secret(); err != nil || string(b) != " pass word " {
		t.Fatalf("secret %q %v", b, err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	if _, err := two.Secret(); err == nil || !strings.Contains(err.Error(), "LoadCredential") {
		t.Fatalf("no credentials: %v", err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", creds)
	write(filepath.Join(creds, "two"), "secret-2")
	if b, err := two.Secret(); err != nil || string(b) != "secret-2" {
		t.Fatalf("credential %q %v", b, err)
	}
	for _, pw := range []string{"", "new"} {
		if err := SetDatabasePassword(file, lab.Path, "Lab", pw); !errors.Is(err, ErrPasswordFile) {
			t.Fatalf("set %q: %v", pw, err)
		}
	}
	if _, err := Parse([]byte("databases:\n  - name: Lab\n    path: lab.okca\n    password: a\n    password_file: b\n"), dir); err == nil {
		t.Fatal("password and password_file accepted together")
	}
}
