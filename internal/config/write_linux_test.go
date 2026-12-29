package config

import (
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// limitFileSize makes writes beyond n bytes of a file fail, as on a full
// disk, until the returned function is called.
func limitFileSize(t *testing.T, n uint64) func() {
	t.Helper()
	signal.Ignore(syscall.SIGXFSZ)
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: n, Max: old.Max}); err != nil {
		t.Fatal(err)
	}
	return func() {
		syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old)
		signal.Reset(syscall.SIGXFSZ)
	}
}

// TestWriteFileFails: a write that fails half way leaves the file as it
// was, whether it is replaced or written in place.
func TestWriteFileFails(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, FileName)
	in := strings.Repeat("# a comment\n", 80) + "general:\n  password_hash: \"x\"\n"
	if err := os.WriteFile(file, []byte(in), 0o600); err != nil {
		t.Fatal(err)
	}
	long := []byte(in + strings.Repeat("# more\n", 200))
	for name, write := range map[string]func() error{
		"replace":  func() error { return WriteFile(file, long, true) },
		"in place": func() error { return overwriteFile(file, long, 0o600) },
	} {
		done := limitFileSize(t, uint64(len(in)+100))
		err := write()
		done()
		if err == nil {
			t.Fatalf("%s: no error", name)
		}
		if b, _ := os.ReadFile(file); string(b) != in {
			t.Fatalf("%s: the file changed: %d bytes, had %d", name, len(b), len(in))
		}
	}
	if fs, _ := os.ReadDir(dir); len(fs) != 1 {
		t.Fatalf("files left behind: %v", fs)
	}
}
