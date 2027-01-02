//go:build windows || darwin

package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/desktop"
)

// windowTest is set to the app's folder in the process that runs the app
// for TestWindow: a window needs the main thread, which tests do not have.
const windowTest = "OPENKCA_WINDOW_TEST"

// windowJS runs in every page of the window and goes through the app.
//
//go:embed testdata/window.js
var windowJS []byte

func TestMain(m *testing.M) {
	if folder := os.Getenv(windowTest); folder != "" {
		runWindow(folder)
		return
	}
	os.Exit(m.Run())
}

// runWindow is the app as main runs it, but files are saved without asking,
// and every page has windowJS, which ends it.
func runWindow(folder string) {
	var w *window
	w, err := open(desktop.Options{Folder: folder,
		Save:  func(name string) (string, error) { return filepath.Join(folder, "saved-"+name), nil },
		Print: func() { os.WriteFile(filepath.Join(folder, "printed"), nil, 0o600) },
		Handler: func(pages http.Handler) http.Handler {
			return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/window-test.js":
					rw.Header().Set("Content-Type", "text/javascript")
					rw.Write(windowJS)
					return
				case "/window-test.xdb":
					http.ServeFile(rw, r, filepath.FromSlash("../../testdata/xdb/sample.xdb"))
					return
				case "/window-test":
					f, _ := os.Create(filepath.Join(folder, "report.json"))
					f.ReadFrom(r.Body)
					f.Close()
					go w.app.Quit()
					return
				}
				rec := httptest.NewRecorder()
				pages.ServeHTTP(rec, r)
				for k, v := range rec.Header() {
					rw.Header()[k] = v
				}
				rw.Header().Del("Content-Length")
				rw.WriteHeader(rec.Code)
				b := rec.Body.Bytes()
				if strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
					b = bytes.Replace(b, []byte("</head>"), []byte(`<script src="/window-test.js" defer></script></head>`), 1)
				}
				rw.Write(b)
			})
		}})
	if err != nil {
		panic(err)
	}
	if err := w.app.Run(); err != nil {
		panic(err)
	}
}

// tempDir is t.TempDir for a folder that the web view had: on Windows, its
// processes write there for a moment after the app has ended. What they
// leave behind is no failure.
func tempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "openkca-window")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for range 50 {
			if err = os.RemoveAll(dir); err == nil {
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
		t.Logf("the folder stays: %v", err)
	})
	return dir
}

// TestWindow goes through the app in its real window, with the web view of
// this system: start, a new database, opening it, saving files, uploading
// one, a database that is only read and closing.
func TestWindow(t *testing.T) {
	folder := filepath.Join(tempDir(t), "OpenKCA")
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0])
	cmd.Env = append(os.Environ(), windowTest+"="+folder)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Start()
	if err != nil {
		t.Fatal(err)
	}
	// Started again meanwhile, the app leaves it to the first one.
	for range 300 {
		if b, _ := os.ReadFile(filepath.Join(folder, "openkca.log")); bytes.Contains(b, []byte("server login")) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	second := exec.CommandContext(ctx, os.Args[0])
	second.Env = cmd.Env
	if b, err := second.CombinedOutput(); err != nil {
		t.Errorf("starting the app again: %v\n%s", err, b)
	}
	err = cmd.Wait()
	log, _ := os.ReadFile(filepath.Join(folder, "openkca.log"))
	if err != nil {
		t.Fatalf("the app: %v\n%s\nits log:\n%s", err, out.String(), log)
	}
	var report struct {
		Failed string   // what went wrong, "" for nothing
		Steps  []string // what was done
		Facts  map[string]any
	}
	b, err := os.ReadFile(filepath.Join(folder, "report.json"))
	if err == nil {
		err = json.Unmarshal(b, &report)
	}
	if err != nil {
		t.Fatalf("the report: %v\n%s\nits log:\n%s", err, out.String(), log)
	}
	t.Logf("done: %s", strings.Join(report.Steps, ", "))
	t.Logf("the web view: %v", report.Facts)
	if report.Failed != "" {
		t.Errorf("%s\nits log:\n%s", report.Failed, log)
	}
	if n := strings.Count(string(log), "OpenKCA started"); n != 1 {
		t.Errorf("the app started %d times:\n%s", n, log)
	}
	// Closed in order: the database is not locked and nothing is left open.
	if !strings.Contains(string(log), "OpenKCA ends") {
		t.Errorf("the app did not end as it should:\n%s", log)
	}
	if b, err := os.ReadFile(filepath.Join(folder, "saved-code.txt")); err != nil || string(b) != "ABCD-1234\n" {
		t.Errorf("the saved backup code: %q, %v", b, err)
	}
	if l, _ := filepath.Glob(filepath.Join(folder, "saved-desk-audit-*.csv")); len(l) != 1 {
		t.Errorf("the saved audit logs are %q", l)
	}
	if l, _ := os.ReadDir(filepath.Join(folder, "data")); len(l) == 0 || slices.ContainsFunc(l, func(e os.DirEntry) bool { return strings.HasPrefix(e.Name(), "old") }) {
		t.Errorf("the folder of the databases has %v", l)
	}
	if _, err := os.Stat(filepath.Join(folder, "printed")); err != nil {
		t.Error("the print button did nothing")
	}
}
