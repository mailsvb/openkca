package web

import (
	"bytes"
	"crypto/subtle"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/mailsvb/openkca/internal/auth"
	"github.com/mailsvb/openkca/internal/config"
	"github.com/mailsvb/openkca/internal/i18n"
	"github.com/mailsvb/openkca/internal/tlscert"
)

// WizardRedirectDelay is how long the wizard's last page waits, in
// seconds, before it sends the browser to the configured server.
const WizardRedirectDelay = 5

// WizardConfig configures the first-start setup wizard.
type WizardConfig struct {
	Catalog *i18n.Catalog
	// Token is the one-time secret the server prints to its console and
	// log; the form is applied only with it.
	Token string
	// Apply writes the administrator's account and the configuration with
	// the answers: username and password, HTTPS (false: plain HTTP) and the WebAuthn rp_id, "" for
	// none.
	Apply func(username string, password []byte, https bool, rpID string) error
	// State reads the configuration file as it is now; nil for none.
	State  func() WizardState
	Logger *slog.Logger
}

// WizardState is what the first start finds already configured.
type WizardState struct {
	Exists bool  // there is a configuration file
	HTTPS  *bool // its general.https, nil when left out
	Certs  tlscert.Result
}

// faults are why HTTPS cannot be used with the configuration.
func (st WizardState) faults() (l []string) {
	if st.Certs.Err != nil {
		l = append(l, st.Certs.Err.Error())
	}
	for _, err := range st.Certs.Faults {
		l = append(l, err.Error())
	}
	return l
}

// scheme is the choice the form starts with: HTTPS when it works, unless a
// configuration without certificate settings has plain HTTP.
func (st WizardState) scheme() string {
	if !st.Certs.Valid() || st.Exists && !st.Certs.Configured && (st.HTTPS == nil || !*st.HTTPS) {
		return "http"
	}
	return "https"
}

// Wizard serves the setup form of the first start, before there is an
// administrator: the username and password, HTTP or HTTPS and, without a
// configuration file, the host name for security keys and passkeys. HTTPS
// cannot be chosen while its certificate settings are faulty. The form is
// guarded by a one-time token.
type Wizard struct {
	cfg       WizardConfig
	templates map[string]*template.Template
	mux       *http.ServeMux

	mu      sync.Mutex
	applied string // the URL the browser is sent to, once applied
	done    chan struct{}
}

// NewWizard builds the wizard.
func NewWizard(cfg WizardConfig) (*Wizard, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	t, err := parseTemplateSet(cfg.Catalog, false)
	if err != nil {
		return nil, err
	}
	z := &Wizard{cfg: cfg, templates: t, mux: http.NewServeMux(), done: make(chan struct{})}
	static, _ := fs.Sub(staticFS, "static")
	z.mux.Handle("GET /static/", http.StripPrefix("/static/", staticHandler(http.FileServerFS(static))))
	z.mux.HandleFunc("GET "+HealthPath, healthz)
	z.mux.HandleFunc("GET /{$}", z.form)
	z.mux.HandleFunc("GET /setup", z.form)
	z.mux.HandleFunc("POST /setup", z.apply)
	z.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
	})
	return z, nil
}

// Done is closed once the configuration has been written.
func (z *Wizard) Done() <-chan struct{} { return z.done }

// ServeHTTP applies the security headers of the web UI, without HSTS: the
// server may continue over plain HTTP on the same port.
func (z *Wizard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "+
		"form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'")
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	if !strings.HasPrefix(r.URL.Path, "/static/") {
		h.Set("Cache-Control", "no-store")
	}
	z.mux.ServeHTTP(w, r)
}

func (z *Wizard) tokenOK(token string) bool {
	return token != "" && subtle.ConstantTimeCompare([]byte(token), []byte(z.cfg.Token)) == 1
}

// form shows the setup form; a token in the query (?token=) fills its
// token field.
func (z *Wizard) form(w http.ResponseWriter, r *http.Request) {
	if target := z.target(); target != "" {
		z.render(w, r, http.StatusOK, doneData(target))
		return
	}
	st := z.state()
	token := strings.TrimSpace(r.URL.Query().Get("token"))
	data := map[string]any{"Token": token, "Scheme": st.scheme(), "Username": auth.DefaultUsername, "MaxUsername": auth.MaxUsername}
	st.show(data, z.tokenOK(token))
	z.render(w, r, http.StatusOK, data)
}

func (z *Wizard) state() WizardState {
	if z.cfg.State == nil {
		return WizardState{}
	}
	return z.cfg.State()
}

// show adds what is configured to a page's data. What is wrong with it, with
// the names of files, is for those with the token.
func (st WizardState) show(data map[string]any, known bool) {
	data["Exists"], data["Configured"] = st.Exists, st.Certs.Configured
	faults := st.faults()
	data["NoHTTPS"] = len(faults) > 0
	if !known {
		return
	}
	data["Faults"] = faults
	if st.Certs.PQC != nil && len(faults) == 0 {
		data["PQC"] = st.Certs.PQC.Error()
	}
}

func (z *Wizard) apply(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	// pasted tokens may come with spaces or a line break
	token := strings.TrimSpace(r.PostFormValue("token"))
	pw, again := []byte(r.PostFormValue("password")), []byte(r.PostFormValue("password2"))
	defer clear(pw)
	defer clear(again)
	username, nameOK := auth.ValidUsername(r.PostFormValue("username"))
	scheme := r.PostFormValue("scheme")
	rpID := strings.ToLower(strings.TrimSpace(r.PostFormValue("rp_id")))
	data := map[string]any{"Token": token, "Scheme": scheme, "RPID": rpID,
		"Username": username, "MaxUsername": auth.MaxUsername}
	st := z.state()
	if st.Exists {
		rpID = "" // the file has it
	}
	st.show(data, z.tokenOK(token))
	fail := func(key string) {
		data["Error"] = key
		status := http.StatusUnprocessableEntity
		if key == "setup.error.token" {
			status = http.StatusForbidden
			data["Token"] = ""
		}
		z.render(w, r, status, data)
	}
	switch {
	case !z.tokenOK(token):
		fail("setup.error.token")
		return
	case r.PostFormValue("check") != "":
		if data["Scheme"] = st.scheme(); !nameOK {
			data["Username"] = auth.DefaultUsername
		}
		data["Checked"] = st.Certs.Valid()
		z.render(w, r, http.StatusOK, data)
		return
	case !nameOK:
		fail("setup.error.username")
		return
	case len(pw) < auth.MinPassword:
		fail("setup.error.short")
		return
	case !bytes.Equal(pw, again):
		fail("setup.error.mismatch")
		return
	case scheme != "https" && scheme != "http":
		fail("setup.error.scheme")
		return
	case scheme == "https" && !st.Certs.Valid():
		data["Scheme"] = "http"
		fail("setup.error.tls")
		return
	}
	if err := config.CheckRPID(rpID); err != nil {
		fail("setup.error.rpid")
		return
	}

	z.mu.Lock()
	defer z.mu.Unlock()
	if z.applied != "" {
		z.render(w, r, http.StatusOK, doneData(z.applied))
		return
	}
	if err := z.cfg.Apply(username, pw, scheme == "https", rpID); err != nil {
		z.cfg.Logger.Error("first-start setup failed", "err", err)
		fail("setup.error.write")
		return
	}
	// The browser comes back to the host and port it used for the wizard.
	z.applied = scheme + "://" + r.Host + "/"
	z.cfg.Logger.Info("first-start setup applied", "username", username, "scheme", scheme, "rp_id", rpID)
	z.render(w, r, http.StatusOK, doneData(z.applied))
	close(z.done)
}

func (z *Wizard) target() string {
	z.mu.Lock()
	defer z.mu.Unlock()
	return z.applied
}

func doneData(target string) map[string]any {
	return map[string]any{"Done": true, "Target": target, "Seconds": WizardRedirectDelay,
		"Refresh": strconv.Itoa(WizardRedirectDelay) + ";url=" + target}
}

func (z *Wizard) render(w http.ResponseWriter, r *http.Request, status int, data map[string]any) {
	pr := z.cfg.Catalog.Match(r.Header.Get("Accept-Language"))
	t := z.templates[pr.Tag.String()]
	if t == nil {
		t = z.templates["en"]
	}
	p := &page{Title: "setup.title", Lang: pr.Tag.String(), Data: data}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "setup", p); err != nil {
		z.cfg.Logger.Error("template failed", "template", "setup", "err", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write(buf.Bytes())
}
