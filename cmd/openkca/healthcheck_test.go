package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/auth"
	"github.com/mailsvb/openkca/internal/config"
	"github.com/mailsvb/openkca/internal/web"
)

func writeHealthConfig(t *testing.T, general string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), config.FileName)
	if err := os.WriteFile(path, []byte("general:\n"+general), 0o600); err != nil {
		t.Fatal(err)
	}
	accounts, err := auth.OpenUsers(filepath.Join(filepath.Dir(path), config.DataDirName))
	if err != nil {
		t.Fatal(err)
	}
	if err := accounts.CreateAdmin("admin", auth.HashPassword([]byte("serverpass1")), time.Now()); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestHealthURL(t *testing.T) {
	for general, want := range map[string]string{
		"  https: false\n":                               "http://127.0.0.1:9080/healthz",
		"  listen: \":9443\"\n  https: true\n":           "https://127.0.0.1:9443/healthz",
		"  listen: \"0.0.0.0:80\"\n":                     "http://127.0.0.1:80/healthz",
		"  listen: \"[::]:80\"\n":                        "http://127.0.0.1:80/healthz",
		"  listen: \"[::1]:80\"\n":                       "http://[::1]:80/healthz",
		"  listen: \"192.0.2.7:https\"\n  https: true\n": "https://192.0.2.7:443/healthz",
	} {
		if got, err := healthURL(writeHealthConfig(t, general)); err != nil || got != want {
			t.Errorf("%q: %q, %v, want %q", general, got, err, want)
		}
	}
	// the setup wizard, while there is no administrator
	path := writeHealthConfig(t, "  listen: \":80\"\n  https: false\n")
	os.RemoveAll(filepath.Join(filepath.Dir(path), config.DataDirName))
	if got, err := healthURL(path); err != nil || got != "https://127.0.0.1:80/healthz" {
		t.Errorf("no administrator: %q %v", got, err)
	}
	// and before there is a configuration file
	got, err := healthURL(filepath.Join(t.TempDir(), config.FileName))
	if want := "https://127.0.0.1:9080/healthz"; err != nil || got != want {
		t.Errorf("no configuration: %q, %v, want %q", got, err, want)
	}
	for _, general := range []string{"  listen: \"9080\"\n", "  no_such_key: 1\n"} {
		if got, err := healthURL(writeHealthConfig(t, general)); err == nil {
			t.Errorf("%q: no error, %q", general, got)
		}
	}
}

func TestHealthcheck(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != web.HealthPath {
			http.NotFound(w, r)
		}
	})
	plain := httptest.NewServer(ok)
	defer plain.Close()
	secure := httptest.NewTLSServer(ok) // a certificate nobody trusts
	defer secure.Close()
	argsFor := func(ts *httptest.Server, https string) []string {
		return []string{"--config", writeHealthConfig(t, "  listen: \""+ts.Listener.Addr().String()+"\"\n  https: "+https+"\n")}
	}
	if err := healthcheck(argsFor(plain, "false")); err != nil {
		t.Errorf("HTTP: %v", err)
	}
	if err := healthcheck(argsFor(secure, "true")); err != nil {
		t.Errorf("HTTPS: %v", err)
	}

	gone := httptest.NewServer(ok)
	args := argsFor(gone, "false")
	gone.Close()
	if err := healthcheck(args); err == nil {
		t.Error("nothing listens: no error")
	}
}

func TestCheckHealthFailures(t *testing.T) {
	release := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/ok", http.StatusSeeOther)
		case "/error":
			w.WriteHeader(http.StatusInternalServerError)
		case "/hang":
			<-release
		}
	}))
	defer ts.Close()
	defer close(release)
	for path, want := range map[string]string{"/redirect": "303", "/error": "500", "/hang": "deadline"} {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		err := checkHealth(ctx, ts.URL+path)
		cancel()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %s", path, err, want)
		}
	}
}
