package web

import (
	"bytes"
	"context"
	"fmt"
	"github.com/mailsvb/openkca/internal/db"
	"html/template"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mailsvb/openkca/internal/auth"
	"github.com/mailsvb/openkca/internal/codec"
	"github.com/mailsvb/openkca/internal/i18n"
	"github.com/mailsvb/openkca/internal/session"
	"github.com/mailsvb/openkca/internal/store"
	"github.com/mailsvb/openkca/internal/vault"
)

// page is the data every template receives.
type page struct {
	Title     string // message key
	Error     string // message key
	ErrorArg  string // its argument, if any
	Notice    string // message key
	NoticeArg string // its argument, if any
	// NoticeLevel colours the notice's popup: "success", or "warning" for
	// notices that ask the user to do something (set by render).
	NoticeLevel string
	// Activity names the popup a form opened when it was submitted (an id
	// the browser chose); the result's popup replaces it (set by render).
	Activity string
	CSRF     string
	DB       *dbHeader
	Tab      string
	Data     map[string]any
	Lang     string
	Side     *sideNav // the sidebar's database list, when no database is shown
	// ExpertForm names the page's form that the app bar's expert switch
	// submits (so that typed input is kept), "" for its own form.
	ExpertForm string
	// PasskeyUpgrade asks the browser to offer the user a passkey for the
	// server login, right after a login with the password (set by render).
	PasskeyUpgrade bool
	// Session is how long the session lasts, for the browser to follow
	// (dialog#session), PasskeyLogin whether it can sign in again with a
	// passkey, and Here this page's address (set by render).
	Session      sessionState
	PasskeyLogin bool
	Here         string
	User         string // the username of who is signed in
	Admin        bool   // it is the administrator
	// Restoring means that the user has to restore the account first:
	// nothing else is there. KeyLogin is whether they can sign in again with
	// a security key, HasPassword with a password, and NoCode that their
	// account has no backup code (set by render).
	Restoring, KeyLogin, HasPassword, NoCode bool
}

// sideNav is what the sidebar lists while no database is shown: every
// database, which of them this browser has open, and the one whose
// password dialog opens on load (after a failed attempt or a redirect from
// a page of a closed database).
type sideNav struct {
	Databases   []store.Info
	Open        map[string]bool
	Selected    string
	DialogError string // a dblogin.error.* key for the Selected database
	Next        string // the page of the Selected database to go on with, "" for its first
	WebAuthn    bool
}

type dbHeader struct {
	Name       string // the name in URLs
	Label      string // the name shown: the configured name, else Name
	Background bool   // OpenKCA keeps the database open on its own
	ReadOnly   bool   // opened read-only from a file (store.Read)
	Schema     int
	NoBackup   bool // the database has no backup code yet
	NoPassword bool // it opens only with security keys and passkeys
	Restoring  bool // opened with the backup code: nothing but restoring the access is there
	Alerts     []dbAlert

	// The database menu's dialogs and the authentication dialog.
	Keys        bool          // security keys or passkeys can confirm (WebAuthn on and some added)
	Here        string        // this page's address, where the dialogs return to
	HereURI     string        // the same with its query, where the expert switch returns to
	Expert      bool          // the database shows expert fields
	Reauth      bool          // open the authentication dialog on load
	ReauthError string        // its error, a message key
	Approve     string        // the action it approves, "" for none
	ApproveText string        // what that does
	Approval    string        // an approval just given, for the page's forms (without JavaScript)
	Dialog      string        // the database menu dialog open on load: "dump", "rekey", "import" or "import-review"
	DialogError string        // its error, a message key
	MaxUploadMB int64         // the import size limit
	Review      *importReview // the checked import, while one is pending
}

// dbAlert is one entry of the database status menu in the app bar.
type dbAlert struct {
	ID    string // a stable name, for tests and styling
	Level string // "warn" or "error"
	Msg   string // message key
	Arg   any    // its argument, nil for none
	Sub   string // a second message key, shown after the first
	Link  string // where to fix it, "" for none
	LinkT string // the link's message key
}

// Level is the overall state of the database: "error" when any alert is
// an error, "warn" when there is any other alert, else "ok".
func (h *dbHeader) Level() string {
	lv := "ok"
	for _, a := range h.Alerts {
		if a.Level == "error" {
			return "error"
		}
		lv = "warn"
	}
	return lv
}

// warnNotices are the notices shown as warnings (yellow) rather than
// successes: they ask the user to do something.
var warnNotices = map[string]bool{
	"methods.notice.rekeyed": true,
	"converted.ownpass":      true,
}

var tabs = []string{"certs", "keys", "requests", "templates", "connectors"}

// dbTabs are the database's own pages, listed after the item tabs.
var dbTabs = []string{"trash", "audit", "options"}

func (s *Server) parseTemplates() error {
	t, err := parseTemplateSet(s.cfg.Catalog, s.cfg.Desktop != nil)
	s.templates = t
	return err
}

// parseTemplateSet parses every template once per language of cat, for the
// desktop app or a server.
func parseTemplateSet(cat *i18n.Catalog, desktop bool) (map[string]*template.Template, error) {
	set := map[string]*template.Template{}
	files, err := templateFS.ReadDir("templates")
	if err != nil {
		return nil, err
	}
	for _, tag := range cat.Languages() {
		pr := cat.Match(tag.String())
		t := template.New("").Funcs(funcs(pr, desktop))
		for _, f := range files {
			b, err := templateFS.ReadFile(path.Join("templates", f.Name()))
			if err != nil {
				return nil, err
			}
			if _, err := t.New(strings.TrimSuffix(f.Name(), ".html")).Parse(string(b)); err != nil {
				return nil, fmt.Errorf("template %s: %w", f.Name(), err)
			}
		}
		set[tag.String()] = t
	}
	return set, nil
}

func funcs(pr *i18n.Printer, desktop bool) template.FuncMap {
	return template.FuncMap{
		"T":     pr.T,
		"asset": assetURL,
		"time": func(t time.Time) string {
			if t.IsZero() {
				return ""
			}
			return t.UTC().Format("2006-01-02 15:04")
		},
		"stamp": func(t time.Time) string {
			if t.IsZero() {
				return ""
			}
			return t.UTC().Format(time.DateTime)
		},
		"date": func(t time.Time) string {
			if t.IsZero() {
				return ""
			}
			return t.UTC().Format("2006-01-02")
		},
		"size": func(n int64) string {
			switch {
			case n >= 1<<20:
				return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
			case n >= 1<<10:
				return fmt.Sprintf("%.1f kB", float64(n)/(1<<10))
			}
			return fmt.Sprintf("%d B", n)
		},
		"desktop": func() bool { return desktop },
		"tabs": func() []string {
			if desktop {
				return slices.DeleteFunc(slices.Clone(tabs), func(t string) bool { return t == "connectors" })
			}
			return tabs
		},
		"dbtabs": func() []string { return dbTabs },
		"join":   strings.Join,
		"bit":    func(v, i int) bool { return v&(1<<i) != 0 },
		"has": func(list []string, v string) bool {
			for _, x := range list {
				if x == v {
					return true
				}
			}
			return false
		},
		"otherEKU": func(list, known []string) string {
			var out []string
			for _, x := range list {
				k := false
				for _, y := range known {
					k = k || x == y
				}
				if !k {
					out = append(out, x)
				}
			}
			return strings.Join(out, ", ")
		},
		"flag": func(f codec.Flags, name string) bool {
			return f&map[string]codec.Flags{"private": codec.FPrivate, "crypt": codec.FCrypt}[name] != 0
		},
		"methodIcon": func(kind string) string { return strings.ReplaceAll(kind, "-", "_") },
		"dict": func(kv ...any) map[string]any {
			m := map[string]any{}
			for i := 0; i+1 < len(kv); i += 2 {
				m[fmt.Sprint(kv[i])] = kv[i+1]
			}
			return m
		},
	}
}

// printer chooses the language for a request.
func (s *Server) printer(r *http.Request) *i18n.Printer {
	lang := ""
	if ss := serverSession(r); ss != nil {
		lang = ss.Lang
	}
	return s.cfg.Catalog.Match(lang, r.Header.Get("Accept-Language"))
}

// render executes a page template (or, for htmx requests, a named fragment
// when frag is set in p.Data["fragment"]).
func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name string, p *page) {
	pr := s.printer(r)
	t := s.templates[pr.Tag.String()]
	if t == nil {
		t = s.templates["en"]
	}
	p.Lang = pr.Tag.String()
	p.NoticeLevel = "success"
	if warnNotices[p.Notice] {
		p.NoticeLevel = "warning"
	}
	p.Activity = activityOf(r)
	if ss := serverSession(r); ss != nil {
		u := s.currentUser(r)
		p.CSRF, p.User, p.Admin = ss.CSRF, u.Username, u.Admin()
		p.PasskeyUpgrade = s.webauthn != nil && len(u.Keys) < auth.MaxPasskeys && ss.UpgradeDue()
		p.Restoring, p.HasPassword = ss.Restoring(), u.PasswordHash != "" || u.Logins() == 0
		p.KeyLogin = s.webauthn != nil && slices.ContainsFunc(u.Keys, func(k auth.Passkey) bool { return k.SecurityKey() })
		p.NoCode = !p.Restoring && u.BackupCode == nil
		p.PasskeyLogin, p.Here = s.passkeyLogin(), "/"
		if r.Method == http.MethodGet {
			p.Here = r.URL.EscapedPath()
		}
		name := ""
		if ds := dbSession(r); ds != nil && ds.Ready() && !ds.Restoring() {
			name = ds.DBName
		}
		p.Session = s.sessionState(ss, name)
	}
	if ds := dbSession(r); ds != nil && p.DB == nil {
		p.DB = s.header(r, ds)
	}
	exec := name
	if frag, ok := p.Data["fragment"].(string); ok && isHTMX(r) {
		exec = frag
	}
	if exec == name && p.CSRF != "" && p.DB == nil && p.Side == nil && !p.Restoring {
		p.Side = s.sideNav(r)
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, exec, p); err != nil {
		s.log.Error("template failed", "template", exec, "err", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write(buf.Bytes())
}

// sideNav collects the sidebar's database list for a signed-in browser.
func (s *Server) sideNav(r *http.Request) *sideNav {
	n := &sideNav{WebAuthn: s.webauthn != nil, Selected: r.URL.Query().Get("db")}
	infos, err := s.store.Scan(r.Context())
	if err != nil {
		s.log.Warn("listing databases failed", "err", err)
	}
	n.Databases = infos
	if ss := serverSession(r); ss != nil {
		n.Open = s.dbs.OpenDatabases(ss.ID)
	}
	if e := r.URL.Query().Get("error"); strings.HasPrefix(e, "dblogin.error.") && n.Selected != "" {
		n.DialogError = e
	}
	if n.Selected != "" {
		n.Next = safeNext(r.URL.Query().Get("next"), dbPath(n.Selected))
	}
	return n
}

func (s *Server) header(r *http.Request, ds *session.Session) *dbHeader {
	h := &dbHeader{Name: ds.DBName, Label: ds.DBName, Schema: db.Schema}
	if c, ok := s.store.ConfiguredDB(ds.DBName); ok {
		h.Label, h.Background = c.Label, c.Background
	}
	if ds.Handle != nil && ds.Handle.ReadOnly {
		h.ReadOnly = true
		if info, err := s.store.Lookup(r.Context(), ds.DBName); err == nil {
			h.Label = info.Label
		}
	}
	if ds.Handle != nil && ds.Ready() {
		if h.Restoring = ds.Restoring(); h.Restoring {
			return h // the page has no menus or dialogs that need more
		}
		h.NoBackup = !ds.Handle.HasBackupCode(r.Context())
		h.Alerts = s.dbAlerts(r.Context(), ds, h.NoBackup)
		if snap, err := ds.Handle.Snapshot(r.Context()); err == nil {
			h.Expert = store.Expert(snap)
		}
		if ms, err := ds.Handle.Methods(r.Context()); err == nil {
			h.NoPassword = !slices.ContainsFunc(ms, func(m db.UnlockMethod) bool { return m.Type == vault.SlotPassword })
			if s.webauthn != nil {
				h.Keys = slices.ContainsFunc(ms, func(m db.UnlockMethod) bool {
					return m.WebAuthn() && (!m.ServerPasskey() || s.ownServerPasskey(r, m.CredentialID))
				})
			}
		}
	}
	q := r.URL.Query()
	h.Here = r.URL.EscapedPath()
	h.HereURI = hereURI(r)
	if r.Method != http.MethodGet {
		// A page rendered from a form has no address to return to.
		h.Here = dbPath(ds.DBName)
		h.HereURI = h.Here
	}
	if q.Get("reauth") != "" {
		h.Reauth = true
		if a := q.Get("approve"); a != "" && ds.Handle != nil && ds.Ready() {
			// Nothing to ask for what is gone, such as a removed method.
			text, _, ok := s.describeAction(r, ds, a)
			h.Reauth, h.Approve, h.ApproveText = ok, a, text
		}
		if e := methodErrorKey(q.Get("reauth_error")); e != "" {
			h.ReauthError = e
		}
	}
	h.Approval = q.Get("approval")
	h.MaxUploadMB = s.cfg.MaxUpload >> 20
	if d := q.Get("dialog"); d == "dump" || d == "rekey" || d == "import" || d == "import-review" {
		h.Dialog = d
		if d == "import-review" {
			if pi, ok := ds.Pending().(*pendingImport); ok {
				h.Review = s.reviewOf(r, pi)
			} else {
				h.Dialog = "import"
			}
		}
		switch e := q.Get("error"); {
		case e == "dump.error.password", importErrors[e]:
			h.DialogError = e
		case methodErrorKey(e) != "":
			h.DialogError = methodErrorKey(e)
		}
	}
	return h
}

// oneTimeParams are the parameters that do not belong to a page's
// address: notices, errors and open dialogs (app.js has the same list).
var oneTimeParams = []string{"notice", "n", "error", "dialog", "reauth", "reauth_error", "approve", "approval", "activity", "row", "rowdialog", "rowerror"}

// hereURI is the request's path and query without the one-time parameters.
func hereURI(r *http.Request) string {
	q := r.URL.Query()
	for _, k := range oneTimeParams {
		q.Del(k)
	}
	if len(q) == 0 {
		return r.URL.EscapedPath()
	}
	return r.URL.EscapedPath() + "?" + q.Encode()
}

// dbAlerts collects what the database status menu reports: a missing
// backup code, keys still under their imported encryption, and connectors that
// cannot serve.
func (s *Server) dbAlerts(ctx context.Context, ds *session.Session, noBackup bool) []dbAlert {
	if ds.Handle.ReadOnly {
		return nil // nothing could be done about them
	}
	base := dbPath(ds.DBName)
	var out []dbAlert
	if noBackup {
		out = append(out, dbAlert{ID: "nobackup", Level: "warn", Msg: "methods.nobackup", Link: base + "methods?dialog=newmethod-backup-code", LinkT: "methods.nobackup.link"})
	}
	if !ds.Handle.AuditSealed() {
		out = append(out, dbAlert{ID: "auditkey", Level: "error", Msg: "status.auditkey", Link: base + "audit", LinkT: "status.auditkey.link"})
	}
	if f, ok := s.cfg.Background.Failure(ds.DBName); ok {
		out = append(out, dbAlert{ID: "backgroundfailed", Level: "error", Msg: "status.background", Arg: f.Err.Error(),
			Link: base + "methods", LinkT: "status.background.link"})
	}
	if d := s.cfg.Background.Get(ds.DBName); d != nil {
		if st := d.Status(); st.Err != "" {
			out = append(out, dbAlert{ID: "backgroundrun", Level: "error", Msg: "status.backgroundrun", Arg: st.Err})
		}
	}
	snap, err := ds.Handle.Snapshot(ctx)
	if err != nil {
		return out
	}
	if n := legacyKeys(snap, "keys"); n > 0 {
		out = append(out, dbAlert{ID: "legacy", Level: "warn", Msg: "list.legacy", Arg: n, Link: base + "keys?legacy=1", LinkT: "list.legacy.show"})
	}
	if s.store.ServesOCSP(ds.DBName) {
		for _, ca := range store.OCSPResponderDue(snap, time.Now()) {
			out = append(out, dbAlert{ID: "ocsp", Level: "warn", Msg: "status.ocsp", Arg: ca.Name,
				Link: base + "item/" + strconv.FormatInt(ca.ID, 10), LinkT: "status.ocsp.link"})
		}
	}
	if s.cfg.Desktop != nil {
		return out // connectors of a database from a server rest here
	}
	notBG := false
	for _, c := range snap.Connectors {
		link := base + "connectors/" + strconv.FormatInt(c.ID, 10)
		if !knownConnector(c) {
			link = base + "connectors" // no page of its own
		}
		switch p := s.problemOf(ctx, ds.DBName, snap, c); p {
		case "", "disabled":
		case "not_background":
			notBG = true
		default:
			out = append(out, dbAlert{ID: "connector", Level: "error", Msg: "status.connector", Arg: c.Name, Sub: "connector.problem." + p,
				Link: link, LinkT: "status.connector.link"})
		}
	}
	if notBG {
		out = append(out, dbAlert{ID: "notbackground", Level: "warn", Msg: "connector.notbackground", Link: base + "connectors", LinkT: "status.connectors.link"})
	}
	return out
}
