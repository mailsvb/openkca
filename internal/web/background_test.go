package web

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mailsvb/openkca/internal/background"
	"github.com/mailsvb/openkca/internal/config"
	"github.com/mailsvb/openkca/internal/store"
	"github.com/mailsvb/openkca/internal/vault"
)

// TestBackgroundMethod covers the Background unlock method: added in the
// UI, it writes a generated secret to the configuration file and keeps the
// database open; removed, it takes the secret out and closes it. A
// password configured by hand stays a password when the background stops.
func TestBackgroundMethod(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	file := filepath.Join(base, config.FileName)
	if err := os.WriteFile(file, []byte("# databases OpenKCA knows\ndatabases: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := store.New(filepath.Join(base, config.DataDirName))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Create(ctx, "lab", []byte("password-lab"), vault.Default); err != nil {
		t.Fatal(err)
	}
	bg, err := background.Open(ctx, st, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	runCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { bg.Run(runCtx); close(done) }()
	t.Cleanup(func() { stop(); <-done; bg.Close() })
	ts, _ := newTestServer(t, func(c *Config) { c.Store, c.Background, c.ConfigFile = st, bg, file })

	approveAll(ts)
	c := client(t, ts)
	csrf := login(t, ts, c)
	r, _ := c.PostForm(ts.URL+"/db/lab/login", url.Values{"password": {"password-lab"}, "csrf": {csrf}})
	if loc := r.Header.Get("Location"); loc != "/db/lab/" {
		t.Fatalf("login: %s", loc)
	}
	r, _ = c.Get(ts.URL + "/db/lab/methods")
	if p := body(t, r); !strings.Contains(p, `href="?dialog=newmethod-background"`) || !strings.Contains(p, file) {
		t.Fatal("the Background method is not offered")
	}

	// Adding it writes the secret to the file and opens the database.
	r, _ = c.PostForm(ts.URL+"/db/lab/methods/background", url.Values{"csrf": {csrf}})
	if loc := r.Header.Get("Location"); !strings.Contains(loc, "notice=background_on") {
		t.Fatalf("add: %s", loc)
	}
	cfg, err := config.Load(file)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Databases) != 1 || cfg.Databases[0].Name != "lab" || !vault.IsBackgroundSecret(cfg.Databases[0].Password) {
		t.Fatalf("configuration: %+v", cfg.Databases)
	}
	secret := cfg.Databases[0].Password
	d := bg.Get("lab")
	if d == nil || d.Keyring() == nil {
		t.Fatal("not open in the background")
	}
	if c, ok := st.ConfiguredDB("lab"); !ok || !c.Background {
		t.Fatal("the store does not know the database is open in the background")
	}
	m, err := d.Handle.Method(ctx, d.Handle.ConfiguredMethod())
	if err != nil || m.Type != vault.SlotBackground {
		t.Fatalf("configured method %+v %v", m, err)
	}
	// The secret opens the database the way a restart would, but not at
	// the login form.
	if kr, _, err := d.Handle.UnlockConfigured(ctx, []byte(secret)); err != nil {
		t.Fatalf("restart: %v", err)
	} else {
		kr.Wipe()
	}
	if _, err := d.Handle.Unlock(ctx, []byte(secret)); err == nil {
		t.Fatal("the secret works as a password")
	}

	// Now the card is off, the method can be removed, and adding again is
	// refused.
	r, _ = c.Get(ts.URL + "/db/lab/methods")
	p := body(t, r)
	if strings.Contains(p, `href="?dialog=newmethod-background"`) || !strings.Contains(p, "/db/lab/methods/background/stop") ||
		strings.Contains(p, "/methods/"+m.UUID+"/remove") {
		t.Fatal("methods page while open in the background")
	}
	r, _ = c.PostForm(ts.URL+"/db/lab/methods/background", url.Values{"csrf": {csrf}})
	if loc := r.Header.Get("Location"); !strings.Contains(loc, "error=background_on") {
		t.Fatalf("second add: %s", loc)
	}

	// Restoring the access with the backup code leaves it alone.
	r, _ = c.PostForm(ts.URL+"/db/lab/methods/backup-code", url.Values{"csrf": {csrf}})
	code := codeRE.FindStringSubmatch(body(t, r))
	if code == nil {
		t.Fatal("no backup code")
	}
	c.PostForm(ts.URL+"/db/lab/login", url.Values{"method": {"backup_code"}, "code": {code[1]}, "csrf": {csrf}})
	r, _ = c.Get(ts.URL + "/db/lab/restore")
	if p := body(t, r); !strings.Contains(p, "data-restore-kept") {
		t.Fatal("the page does not say that the background method stays")
	}
	r, _ = c.PostForm(ts.URL+"/db/lab/restore", url.Values{"label": {"Lab"}, "password": {"password-new"}, "password2": {"password-new"}, "csrf": {csrf}})
	if loc := r.Header.Get("Location"); loc != "/db/lab/restore/done" {
		t.Fatalf("restore: %s", loc)
	}
	if bg.Get("lab") != d || d.Keyring() == nil {
		t.Fatal("the restore closed the database in the background")
	}
	if kr, _, err := d.Handle.UnlockConfigured(ctx, []byte(secret)); err != nil {
		t.Fatalf("restart after the restore: %v", err)
	} else {
		kr.Wipe()
	}

	// Removing it takes the secret out and closes the database in the
	// background; the web session stays.
	r, _ = c.PostForm(ts.URL+"/db/lab/methods/background/stop", url.Values{"csrf": {csrf}})
	if loc := r.Header.Get("Location"); !strings.Contains(loc, "notice=background_off") {
		t.Fatalf("stop: %s", loc)
	}
	if cfg, err = config.Load(file); err != nil || len(cfg.Databases) != 1 || cfg.Databases[0].Background() {
		t.Fatalf("configuration after stop: %+v %v", cfg, err)
	}
	if bg.Get("lab") != nil || d.Keyring() != nil {
		t.Fatal("still open in the background")
	}
	if c, _ := st.ConfiguredDB("lab"); c.Background {
		t.Fatal("the store still has the database in the background")
	}
	if _, err := d.Handle.Method(ctx, m.UUID); err == nil {
		t.Fatal("the background method was not removed")
	}
	if d.Handle.ConfiguredMethod() != "" {
		t.Fatal("the configured method stayed")
	}
	r, _ = c.Get(ts.URL + "/db/lab/methods")
	if p := body(t, r); !strings.Contains(p, `href="?dialog=newmethod-background"`) {
		t.Fatal("the Background method is not offered again")
	}
	r, _ = c.PostForm(ts.URL+"/db/lab/methods/background/stop", url.Values{"csrf": {csrf}})
	if loc := r.Header.Get("Location"); !strings.Contains(loc, "error=background_off") {
		t.Fatalf("second stop: %s", loc)
	}

	// A password set in the file by hand stays a password.
	if err := config.SetDatabasePassword(file, filepath.Join(st.Dir, "lab.okca"), "lab", "password-new"); err != nil {
		t.Fatal(err)
	}
	if err := bg.Add(ctx, "lab", []byte("password-new")); err != nil {
		t.Fatal(err)
	}
	r, _ = c.Get(ts.URL + "/db/lab/methods")
	if p := body(t, r); !strings.Contains(p, "Stop background") {
		t.Fatal("no way to stop a configured password")
	}
	r, _ = c.PostForm(ts.URL+"/db/lab/methods/background/stop", url.Values{"csrf": {csrf}})
	if loc := r.Header.Get("Location"); !strings.Contains(loc, "notice=background_off_password") {
		t.Fatalf("stop with a password: %s", loc)
	}
	if cfg, err = config.Load(file); err != nil || cfg.Databases[0].Background() || bg.Get("lab") != nil {
		t.Fatalf("after stopping a password: %+v %v", cfg, err)
	}
	if _, err := d.Handle.Unlock(ctx, []byte("password-new")); err != nil {
		t.Fatalf("the password went away: %v", err)
	}
}

// TestBackgroundFailure: a database whose configured secret does not fit
// can still be used in the web UI, which says what is wrong, and there gets
// a new secret or is no longer tried.
func TestBackgroundFailure(t *testing.T) {
	for _, fix := range []string{"renew", "stop"} {
		t.Run(fix, func(t *testing.T) {
			ctx := context.Background()
			base := t.TempDir()
			file := filepath.Join(base, config.FileName)
			if err := os.WriteFile(file, []byte("databases:\n  - name: Lab\n    path: lab.okca\n    password: nope\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			st, err := store.New(filepath.Join(base, config.DataDirName))
			if err != nil {
				t.Fatal(err)
			}
			if err := st.Create(ctx, "lab", []byte("password-lab"), vault.Default); err != nil {
				t.Fatal(err)
			}
			names, err := st.Configure(ctx, []store.Configured{{Label: "Lab", Path: filepath.Join(st.Dir, "lab.okca"), Background: true}})
			if err != nil {
				t.Fatal(err)
			}
			bg, err := background.Open(ctx, st, names, background.Secrets(map[string][]byte{"lab": []byte("nope")}))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(bg.Close)
			ts, _ := newTestServer(t, func(c *Config) { c.Store, c.Background, c.ConfigFile = st, bg, file })
			approveAll(ts)
			c := client(t, ts)
			csrf := login(t, ts, c)
			r, _ := c.Get(ts.URL + "/")
			if p := body(t, r); !strings.Contains(p, `data-background-failure="lab"`) || !strings.Contains(p, "password is wrong") {
				t.Fatal("the dashboard does not show the failure")
			}
			r, _ = c.PostForm(ts.URL+"/db/lab/login", url.Values{"password": {"password-lab"}, "csrf": {csrf}})
			if loc := r.Header.Get("Location"); loc != "/db/lab/" {
				t.Fatalf("login: %s", loc)
			}
			r, _ = c.Get(ts.URL + "/db/lab/methods")
			if p := body(t, r); !strings.Contains(p, `data-alert="backgroundfailed"`) || !strings.Contains(p, "data-background-failure") ||
				!strings.Contains(p, "/db/lab/methods/background/stop") {
				t.Fatal("the methods page does not show the failure")
			}
			path, notice := "/db/lab/methods/background", "notice=background_on"
			if fix == "stop" {
				path, notice = path+"/stop", "notice=background_off_failed"
			}
			r, _ = c.PostForm(ts.URL+path, url.Values{"csrf": {csrf}})
			if loc := r.Header.Get("Location"); !strings.Contains(loc, notice) {
				t.Fatalf("%s: %s", fix, loc)
			}
			cfg, err := config.Load(file)
			if err != nil {
				t.Fatal(err)
			}
			if _, failed := bg.Failure("lab"); failed || (bg.Get("lab") != nil) != (fix == "renew") ||
				vault.IsBackgroundSecret(cfg.Databases[0].Password) != (fix == "renew") || cfg.Databases[0].Background() != (fix == "renew") {
				t.Fatalf("after %s: failed %v, open %v, configuration %+v", fix, failed, bg.Get("lab") != nil, cfg.Databases)
			}
		})
	}
}
