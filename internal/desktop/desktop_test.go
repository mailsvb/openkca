package desktop

import (
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func start(t *testing.T, folder string) *App {
	t.Helper()
	a, err := Start(Options{Folder: folder, Version: "test", Save: func(string) (string, error) { return "", nil },
		Print: func() {}, Failed: func(err error) { t.Error(err) }})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// TestStart: the window gets in with the address it is given, and nobody
// else does. The next start has the same port, as the window's settings
// belong to it.
func TestStart(t *testing.T) {
	folder := filepath.Join(t.TempDir(), "OpenKCA")
	a := start(t, folder)
	jar, _ := cookiejar.New(nil)
	window := &http.Client{Jar: jar}
	r, err := window.Get(a.URL)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusOK || r.Request.URL.Path != "/" {
		t.Errorf("the window got %d at %s", r.StatusCode, r.Request.URL.Path)
	}
	if r, err = http.Get(a.URL); err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusForbidden {
		t.Errorf("the address worked twice: %d", r.StatusCode)
	}
	addr, _, _ := strings.Cut(strings.TrimPrefix(a.URL, "http://"), "/")
	if !strings.HasPrefix(addr, "127.0.0.1:") {
		t.Errorf("the app listens on %s", addr)
	}
	a.Close()
	window.CloseIdleConnections()
	if _, err := http.Get(a.URL); err == nil {
		t.Error("the app answers after it was closed")
	}
	log, _ := os.ReadFile(filepath.Join(folder, logFile))
	if s := string(log); !strings.Contains(s, "OpenKCA started") || !strings.Contains(s, "OpenKCA ends") {
		t.Errorf("the log file has:\n%s", s)
	}

	b := start(t, folder)
	defer b.Close()
	if !strings.Contains(b.URL, addr+"/") {
		t.Errorf("the second start listens on %s, the first did on %s", b.URL, addr)
	}
	// While that one runs the port is taken.
	c := start(t, folder)
	defer c.Close()
	if strings.Contains(c.URL, addr+"/") {
		t.Error("two apps have the same address")
	}
}

// TestStartFails: the app says what is wrong instead of starting half.
func TestStartFails(t *testing.T) {
	folder := t.TempDir()
	if err := os.WriteFile(filepath.Join(folder, dataDir), []byte("a file where the folder belongs"), 0o600); err != nil {
		t.Fatal(err)
	}
	if a, err := Start(Options{Folder: folder}); err == nil {
		a.Close()
		t.Fatal("the app started without a data folder")
	}
	log, _ := os.ReadFile(filepath.Join(folder, logFile))
	if !strings.Contains(string(log), "starting failed") {
		t.Errorf("the log file has:\n%s", log)
	}
}

func TestLogStartsAnew(t *testing.T) {
	folder := t.TempDir()
	path := filepath.Join(folder, logFile)
	if err := os.WriteFile(path, make([]byte, maxLog+1), 0o600); err != nil {
		t.Fatal(err)
	}
	start(t, folder).Close()
	if fi, err := os.Stat(path); err != nil || fi.Size() > maxLog {
		t.Errorf("the log file was not started anew: %v, %v", fi, err)
	}
}

func TestFolder(t *testing.T) {
	dir, err := Folder()
	if err != nil {
		t.Skip(err)
	}
	if filepath.Base(dir) != "OpenKCA" || !filepath.IsAbs(dir) {
		t.Errorf("the folder is %s", dir)
	}
}
