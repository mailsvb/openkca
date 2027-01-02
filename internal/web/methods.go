package web

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/store"
	"github.com/mailsvb/openkca/internal/vault"
)

// methodRow is one unlock method on the methods page.
type methodRow struct {
	db.UnlockMethod
	Configured bool   // the configuration file opens the database with it
	Current    bool   // this session was opened with it
	Orphan     bool   // a server passkey that was removed from the server login
	Owner      string // whose server passkey it is
	// Last means that it cannot be removed: nothing else would open the
	// database any more (lastLogin).
	Last bool
	// Unknown means that nobody recorded whether it was ever used (a user's
	// password from before that was kept).
	Unknown bool
	// Fixed means that it has no name of its own (a user's password and
	// backup code).
	Fixed bool
	// Unused is a background method the configuration file no longer
	// opens the database with.
	Unused bool
}

func (s *Server) methodsData(r *http.Request) (map[string]any, error) {
	ds := dbSession(r)
	ms, err := ds.Handle.Methods(r.Context())
	if err != nil {
		return nil, err
	}
	cfg, cur := ds.Handle.ConfiguredMethod(), ds.Method()
	var rows []methodRow
	var backup *methodRow
	passwords, keys := 0, 0
	// Passwords first, then keys and passkeys, then the backup code, each
	// in the order added.
	for _, t := range vault.SlotTypes {
		for _, m := range ms {
			if m.Type != t {
				continue
			}
			row := methodRow{UnlockMethod: m, Configured: m.UUID == cfg, Current: m.UUID == cur, Last: s.lastLogin(ms, &m)}
			if m.ServerPasskey() {
				row.Owner, row.Orphan = s.serverPasskeyOwner(m.CredentialID)
			}
			row.Unused = m.Type == vault.SlotBackground && !row.Configured
			switch m.Type {
			case vault.SlotBackupCode:
				backup = &row
			case vault.SlotPassword:
				passwords++
			default:
				keys++
			}
			rows = append(rows, row)
		}
	}
	q := r.URL.Query()
	cards, off := s.newMethodCards(r, passwords, keys, backup != nil, s.serverPasskeysFree(r, ms))
	k := s.backgroundOff(ds.DBName)
	if k == "" && !s.currentUser(r).Admin() {
		k = "methods.new.background.admin"
	}
	if k != "" {
		off["background"] = s.printer(r).T(k)
		for i := range cards {
			if cards[i].ID == "background" {
				cards[i].Off = off["background"]
			}
		}
	}
	signal, err := s.methodsSignal(r, ds.Handle, ms)
	if err != nil {
		return nil, err
	}
	data := map[string]any{
		"Base": "/db/" + ds.DBName, "Texts": "methods", "Approval": q.Get("approval"), "CodeFile": ds.DBName + "-backup-code.txt",
		"Methods": rows, "Backup": backup, "Passwords": passwords, "Keys": keys,
		"MaxPasswords": store.MaxPasswords, "MaxKeys": store.MaxWebAuthn, "MaxLabel": store.MaxLabelLength,
		"WebAuthn": s.webauthn != nil, "MinLen": store.MinPasswordLen,
		"MethodDialog": q.Get("dialog"), "MethodError": methodErrorKey(q.Get("error")),
		"NewCards": cards, "NewOff": off, "KindHelp": map[string]string{}, "NewKinds": s.methodKinds(newMethodKinds), "NewStep": newMethodStep(q.Get("dialog")),
		"Signal": signal, "Background": cfg != "", "ConfigFile": s.cfg.ConfigFile, "LastPassword": passwords == 1,
	}
	if f, ok := s.cfg.Background.Failure(ds.DBName); ok {
		data["BackgroundFailure"] = &f
	}
	if d := s.cfg.Background.Get(ds.DBName); d != nil {
		if st := d.Status(); !st.LastRun.IsZero() {
			data["BackgroundRun"] = &st
		}
	}
	return data, nil
}

// methodsSignal is what the browser passes to the Signal API's
// signalAllAcceptedCredentials on the Methods page: every security key
// and passkey of the database, so that the password manager drops the
// passkeys removed here. "" while the database never had one (no user
// handle yet, and none is made for this).
func (s *Server) methodsSignal(r *http.Request, h *store.Handle, ms []db.UnlockMethod) (string, error) {
	if s.webauthn == nil {
		return "", nil
	}
	id, ok, err := h.WebAuthnUserIfSet(r.Context())
	if err != nil || !ok {
		return "", err
	}
	// Not the server passkeys: they belong to the server login's user
	// handle, whose list the Passkeys page sends.
	u := &dbUser{id: id, name: h.Name}
	for i := range ms {
		if ms[i].WebAuthn() && !ms[i].ServerPasskey() {
			u.creds = append(u.creds, credentialOf(&ms[i]))
		}
	}
	return signalJSON(protocol.NewSignalAllAcceptedCredentials(s.cfg.WebAuthn.RPID, u)), nil
}

// serverPasskeyOwner returns the username of whose server passkey credID
// is; gone means that it was removed.
func (s *Server) serverPasskeyOwner(credID []byte) (username string, gone bool) {
	k, ok := s.passkeys.ByCredential(credID)
	if !ok {
		return "", true
	}
	u, ok := s.users.ByID(k.User)
	return u.Username, !ok
}

// ownServerPasskey reports whether credID is a server passkey of who is
// signed in.
func (s *Server) ownServerPasskey(r *http.Request, credID []byte) bool {
	k, ok := s.passkeys.ByCredential(credID)
	return ok && k.User == serverSession(r).User
}

// serverPasskeysFree counts the user's server passkeys that do not open
// the database yet (ms are its unlock methods).
func (s *Server) serverPasskeysFree(r *http.Request, ms []db.UnlockMethod) int {
	if s.webauthn == nil {
		return 0
	}
	return len(s.serverSlotsFree(s.currentUser(r), ms).creds)
}

// lastLogin reports whether m is the last of the unlock methods ms that
// opens the database for its user, and so has to stay: the last password,
// security key or passkey, or, while WebAuthn is off and the keys are of no
// use, the last password.
func (s *Server) lastLogin(ms []db.UnlockMethod, m *db.UnlockMethod) bool {
	if !store.IsLogin(m) {
		return false
	}
	if s.webauthn != nil {
		return store.Logins(ms) <= 1
	}
	return m.Type == vault.SlotPassword &&
		!slices.ContainsFunc(ms, func(o db.UnlockMethod) bool { return o.Type == vault.SlotPassword && o.UUID != m.UUID })
}

// newMethodKinds are the kinds of unlock method the Create overlay offers.
var newMethodKinds = []string{"password", "passkey", "security-key", "server-passkey", "backup-code", "background"}

// newMethodStep is the step of the Create overlay that ?dialog= opens:
// "choose" for newmethod, the kind for newmethod-<kind>, else "" (closed).
func newMethodStep(dialog string) string {
	if dialog == "newmethod" {
		return "choose"
	}
	if k, ok := strings.CutPrefix(dialog, "newmethod-"); ok && slices.Contains(newMethodKinds, k) {
		return k
	}
	return ""
}

// methodKinds returns which of the kinds there are here: the desktop app
// has only passwords and backup codes.
func (s *Server) methodKinds(kinds []string) []string {
	if s.cfg.Desktop == nil {
		return kinds
	}
	return slices.DeleteFunc(slices.Clone(kinds), func(k string) bool { return k != "password" && k != "backup-code" })
}

// newMethodCards are the choices of the Create overlay, and why a kind
// cannot be added now (by kind; absent when it can).
// serverFree counts the server passkeys that do not open the database yet.
func (s *Server) newMethodCards(r *http.Request, passwords, keys int, backup bool, serverFree int) ([]purposeCard, map[string]string) {
	pr := s.printer(r)
	off := map[string]string{}
	if passwords >= store.MaxPasswords {
		off["password"] = pr.T("methods.limit.passwords", store.MaxPasswords)
	}
	for _, k := range []string{"passkey", "security-key", "server-passkey"} {
		switch {
		case s.webauthn == nil:
			off[k] = pr.T("methods.webauthn.off")
		case keys >= store.MaxWebAuthn:
			off[k] = pr.T("methods.limit.keys", store.MaxWebAuthn)
		}
	}
	if _, ok := off["server-passkey"]; !ok && serverFree == 0 {
		if s.passkeys.Count(serverSession(r).User) == 0 {
			off["server-passkey"] = pr.T("methods.new.server-passkey.none")
		} else {
			off["server-passkey"] = pr.T("methods.error.serverpasskey_all")
		}
	}
	if backup {
		off["backup-code"] = pr.T("methods.new.backup.exists")
	}
	var cards []purposeCard
	for _, k := range s.methodKinds(newMethodKinds) {
		cards = append(cards, purposeCard{ID: k, Title: "methods.new." + k, Help: "methods.new." + k + ".help",
			Href: "?dialog=newmethod-" + k, Off: off[k]})
	}
	return cards, off
}

var methodNotices = map[string]bool{"added": true, "removed": true, "renamed": true, "password": true,
	"rekeyed": true, "background_on": true, "background_off": true, "background_off_password": true,
	"background_off_failed": true}

func (s *Server) methodsPage(w http.ResponseWriter, r *http.Request) {
	p := &page{Title: "methods.title", Tab: "methods"}
	q := r.URL.Query()
	if n := q.Get("notice"); methodNotices[n] {
		p.Notice = "methods.notice." + n
	}
	if q.Get("dialog") == "" && methodErrorKey(q.Get("error")) != "" {
		p.Error = methodErrorKey(q.Get("error"))
	}
	s.renderMethods(w, r, http.StatusOK, p)
}

func (s *Server) renderMethods(w http.ResponseWriter, r *http.Request, status int, p *page) {
	data, err := s.methodsData(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for k, v := range p.Data {
		data[k] = v
	}
	p.Title, p.Tab, p.Data = "methods.title", "methods", data
	s.render(w, r, status, "methods", p)
}

// newMethodPage keeps the old addresses of the Create pages working: they
// open the Create overlay of the methods page (on the kind's step).
func (s *Server) newMethodPage(w http.ResponseWriter, r *http.Request) {
	kind := r.PathValue("kind")
	if kind != "" && !slices.Contains(newMethodKinds, kind) {
		http.NotFound(w, r)
		return
	}
	q := url.Values{"dialog": {"newmethod"}}
	if kind != "" {
		q.Set("dialog", "newmethod-"+kind)
	}
	if e := r.URL.Query().Get("error"); methodErrorKey(e) != "" {
		q.Set("error", e)
	}
	http.Redirect(w, r, dbPath(dbSession(r).DBName)+"methods?"+q.Encode(), http.StatusSeeOther)
}

// methodErrors are the unlock method errors a page may show.
var methodErrors = map[string]bool{"confirm": true, "confirm_password": true, "mismatch": true, "short": true,
	"label": true, "toomany": true, "last": true, "last_login": true, "duplicate": true, "haspassword": true, "configured": true, "notpassword": true,
	"background": true, "rekey_password": true, "approve": true, "ratelimit": true,
	"background_on": true, "background_off": true, "background_unavailable": true, "config": true, "password_file": true}

func methodErrorKey(e string) string {
	if methodErrors[e] {
		return "methods.error." + e
	}
	return ""
}

// methodsBack redirects to the methods page with a notice or an error.
func (s *Server) methodsBack(w http.ResponseWriter, r *http.Request, query string) {
	http.Redirect(w, r, dbPath(dbSession(r).DBName)+"methods?"+query, http.StatusSeeOther)
}

// failBack is where a change from a dialog returns with an error: the
// page it came from (field back, below the database; else the methods
// page) with its dialog (field dialog) open again.
func (s *Server) failBack(w http.ResponseWriter, r *http.Request, key string) {
	s.backWith(w, r, "error="+key)
}

// backWith redirects to the page a form came from, with its dialog and
// the query added.
func (s *Server) backWith(w http.ResponseWriter, r *http.Request, query string) {
	ds := dbSession(r)
	back := backPath(r.PostFormValue("back"), ds.DBName)
	if back == dbPath(ds.DBName) {
		back = dbPath(ds.DBName) + "methods"
	}
	if d := r.PostFormValue("dialog"); d != "" && strings.Trim(d, "abcdefghijklmnopqrstuvwxyz0123456789-_") == "" {
		query = "dialog=" + d + "&" + query
	}
	http.Redirect(w, r, withQuery(back, query), http.StatusSeeOther)
}

// confirmed checks the window of a recent authentication; outside of it
// the user is sent back to authenticate first (the page opens the
// authentication dialog; with JavaScript it is asked before sending).
func (s *Server) confirmed(w http.ResponseWriter, r *http.Request) bool {
	if dbSession(r).Confirmed() {
		return true
	}
	s.backWith(w, r, "reauth=1")
	return false
}

// methodError maps a store error to a page error, or fails the request.
func (s *Server) methodError(w http.ResponseWriter, r *http.Request, err error) {
	key := ""
	switch {
	case errors.Is(err, store.ErrShortPassword):
		key = "short"
	case errors.Is(err, store.ErrBadLabel):
		key = "label"
	case errors.Is(err, store.ErrTooManyMethods):
		key = "toomany"
	case errors.Is(err, store.ErrLastMethod):
		key = "last"
	case errors.Is(err, store.ErrConfiguredMethod):
		key = "configured"
	case errors.Is(err, store.ErrNotPassword):
		key = "notpassword"
	case errors.Is(err, store.ErrBackground):
		key = "background"
	case errors.Is(err, db.ErrNoMethod):
		http.NotFound(w, r)
		return
	default:
		s.fail(w, r, err)
		return
	}
	s.failBack(w, r, key)
}

// authStatus tells the page whether a change needs an authentication
// first. An action that needs an approval (approve) always does: the
// answer says what the user approves.
func (s *Server) authStatus(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	out := map[string]any{"confirmed": ds.Confirmed(), "key": s.confirmsWithKey(r, ds)}
	if action := r.URL.Query().Get("approve"); action != "" {
		text, _, ok := s.describeAction(r, ds, action)
		if !ok {
			s.jsonError(w, r, http.StatusNotFound, "methods.error.approve")
			return
		}
		out["confirmed"], out["text"] = false, text
	}
	s.writeJSON(w, http.StatusOK, out)
}

// confirmPassword authenticates the session again with a password of the
// database, and approves the action in the field approve, if any. From
// JavaScript (X-CSRF-Token) it answers JSON; a form returns to the page it
// came from, which then has the approval in its forms.
func (s *Server) confirmPassword(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	js := r.Header.Get("X-CSRF-Token") != ""
	action := r.PostFormValue("approve")
	query := "reauth=1"
	if action != "" {
		query = approveQuery(action)
	}
	fail := func(status int, key string) {
		if js {
			s.jsonError(w, r, status, "methods.error."+key)
			return
		}
		http.Redirect(w, r, withQuery(backPath(r.PostFormValue("back"), ds.DBName), query+"&reauth_error="+key), http.StatusSeeOther)
	}
	// Counted before the (slow) check, as for the logins.
	if !s.keyLimit.Take(ds.ID) {
		fail(http.StatusTooManyRequests, "ratelimit")
		return
	}
	pw := []byte(r.PostFormValue("password"))
	defer clear(pw)
	kr, m, err := ds.Handle.UnlockPassword(r.Context(), pw)
	if err != nil {
		if isWrongSecret(err) {
			ds.Handle.AuditFailure(r.Context(), "database.unlock_failed", 0, "confirmation with a password")
			fail(http.StatusUnauthorized, "confirm_password")
			return
		}
		s.keyLimit.Forgive(ds.ID)
		s.fail(w, r, err)
		return
	}
	kr.Wipe()
	s.keyLimit.Reset(ds.ID)
	token, err := s.proved(r, ds, m, action)
	if err != nil {
		fail(http.StatusConflict, "approve")
		return
	}
	if js {
		s.writeJSON(w, http.StatusOK, map[string]any{"confirmed": true, "approval": token})
		return
	}
	back := backPath(r.PostFormValue("back"), ds.DBName)
	if token != "" {
		back = withQuery(back, "approval="+token)
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

// newPassword reads and checks the two new-password fields.
func newPassword(r *http.Request) ([]byte, string) {
	n1, n2 := []byte(r.PostFormValue("password")), []byte(r.PostFormValue("password2"))
	defer clear(n2)
	if string(n1) != string(n2) {
		clear(n1)
		return nil, "mismatch"
	}
	if len(n1) < store.MinPasswordLen {
		clear(n1)
		return nil, "short"
	}
	return n1, ""
}

func (s *Server) addPassword(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	pw, bad := newPassword(r)
	if bad != "" {
		s.failBack(w, r, bad)
		return
	}
	defer clear(pw)
	if !s.approved(w, r, actAddPassword) {
		return
	}
	if _, err := ds.Handle.AddPassword(r.Context(), ds.Keyring(), r.PostFormValue("label"), pw); err != nil {
		s.methodError(w, r, err)
		return
	}
	s.log.Info("unlock method added", "db", ds.DBName, "type", vault.SlotPassword, "ip", clientIP(r))
	s.methodsBack(w, r, "notice=added")
}

func (s *Server) changeMethodPassword(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	pw, bad := newPassword(r)
	if bad != "" {
		s.failBack(w, r, bad)
		return
	}
	defer clear(pw)
	if !s.approved(w, r, methodAction(r.PathValue("id"), "password")) {
		return
	}
	if err := ds.Handle.ChangePassword(r.Context(), ds.Keyring(), r.PathValue("id"), pw); err != nil {
		s.methodError(w, r, err)
		return
	}
	s.dbs.EndMethod(ds.DBName, r.PathValue("id"), ds.ID, "password changed")
	s.log.Info("database password changed", "db", ds.DBName, "ip", clientIP(r))
	s.methodsBack(w, r, "notice=password")
}

func (s *Server) renameMethod(w http.ResponseWriter, r *http.Request) {
	if !s.approved(w, r, methodAction(r.PathValue("id"), "rename")) {
		return
	}
	ds := dbSession(r)
	if err := ds.Handle.RenameMethod(r.Context(), r.PathValue("id"), r.PostFormValue("label")); err != nil {
		s.methodError(w, r, err)
		return
	}
	s.methodsBack(w, r, "notice=renamed")
}

func (s *Server) removeMethod(w http.ResponseWriter, r *http.Request) {
	if !s.approved(w, r, methodAction(r.PathValue("id"), "remove")) {
		return
	}
	ds := dbSession(r)
	ms, err := ds.Handle.Methods(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if i := slices.IndexFunc(ms, func(m db.UnlockMethod) bool { return m.UUID == r.PathValue("id") }); i >= 0 && s.lastLogin(ms, &ms[i]) {
		s.methodError(w, r, store.ErrLastMethod)
		return
	}
	if err := ds.Handle.RemoveMethod(r.Context(), r.PathValue("id")); err != nil {
		s.methodError(w, r, err)
		return
	}
	s.dbs.EndMethod(ds.DBName, r.PathValue("id"), ds.ID, "unlock method removed")
	s.log.Info("unlock method removed", "db", ds.DBName, "ip", clientIP(r))
	s.methodsBack(w, r, "notice=removed")
}

// backupCode generates (or replaces) the backup code and shows it once.
func (s *Server) backupCode(w http.ResponseWriter, r *http.Request) {
	if !s.approved(w, r, actBackupCode) {
		return
	}
	ds := dbSession(r)
	ms, err := ds.Handle.Methods(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	code, err := ds.Handle.GenerateBackupCode(r.Context(), ds.Keyring())
	if err != nil {
		s.methodError(w, r, err)
		return
	}
	// Whoever restores access with the replaced code can no longer do so.
	for _, old := range ms {
		if old.Type == vault.SlotBackupCode {
			s.dbs.EndMethod(ds.DBName, old.UUID, ds.ID, "backup code replaced")
		}
	}
	s.log.Info("backup code generated", "db", ds.DBName, "ip", clientIP(r))
	s.renderMethods(w, r, http.StatusOK, &page{Notice: "methods.notice.backup", Data: map[string]any{"NewCode": code}})
}

// rekey replaces the data key; the password typed with it is the only
// unlock method kept, and is the approval too.
func (s *Server) rekey(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	if !s.keyLimit.Take(ds.ID) {
		s.failBack(w, r, "ratelimit")
		return
	}
	pw := []byte(r.PostFormValue("password"))
	defer clear(pw)
	kr, err := ds.Handle.ReplaceDataKey(r.Context(), pw)
	if err != nil {
		if isWrongSecret(err) {
			ds.Handle.AuditFailure(r.Context(), "database.unlock_failed", 0, "replacing the data key")
			s.failBack(w, r, "rekey_password")
			return
		}
		s.keyLimit.Forgive(ds.ID)
		s.methodError(w, r, err)
		return
	}
	// Other sessions on this database hold the old data key.
	s.keyLimit.Reset(ds.ID)
	s.dbs.EndDatabase(ds.DBName, ds.ID, "data key replaced")
	ds.SetKeyring(kr)
	if ms, err := ds.Handle.Methods(r.Context()); err == nil && len(ms) == 1 {
		ds.SetMethod(ms[0].UUID)
	}
	s.log.Info("data key replaced", "db", ds.DBName, "ip", clientIP(r))
	s.methodsBack(w, r, "notice=rekeyed")
}

// passwordRedirect keeps the old password page's address working.
func (s *Server) passwordRedirect(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, dbPath(dbSession(r).DBName)+"methods", http.StatusMovedPermanently)
}
