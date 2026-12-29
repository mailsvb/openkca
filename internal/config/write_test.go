package config

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWriteFile(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, FileName)
	check := func(want string, mode os.FileMode) {
		t.Helper()
		b, err := os.ReadFile(file)
		if err != nil || string(b) != want {
			t.Fatalf("content %q %v, want %q", b, err, want)
		}
		if fi, _ := os.Stat(file); runtime.GOOS != "windows" && fi.Mode().Perm() != mode {
			t.Fatalf("mode %v, want %v", fi.Mode().Perm(), mode)
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// A new file is private, an existing one keeps its mode unless it gets
	// a secret.
	must(WriteFile(file, []byte("new"), false))
	check("new", 0o600)
	must(os.Chmod(file, 0o640))
	must(WriteFile(file, []byte("longer text"), false))
	check("longer text", 0o640)
	must(WriteFile(file, []byte("secret"), true))
	check("secret", 0o600)
	// In place, shorter than before.
	must(os.Chmod(file, 0o644))
	must(overwriteFile(file, []byte("ab"), 0o600))
	check("ab", 0o600)
	if fs, _ := os.ReadDir(dir); len(fs) != 1 {
		t.Fatalf("files left behind: %v", fs)
	}
	// A link stays a link.
	if runtime.GOOS == "windows" {
		return
	}
	link := filepath.Join(t.TempDir(), "link.yaml")
	must(os.Symlink(file, link))
	must(WriteFile(link, []byte("through the link"), false))
	check("through the link", 0o600)
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("the link was replaced")
	}
}
