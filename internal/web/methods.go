package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/session"
	"github.com/mailsvb/openkca/internal/store"
	"github.com/mailsvb/openkca/internal/vault"
)

// methodRow is one unlock method on the methods page.
type methodRow struct {
	db.UnlockMethod
	Configured bool // the configuration file opens the database with it
	Current    bool // this session was opened with it
	Orphan     bool // a server passkey that was removed from the server login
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
			row := methodRow{UnlockMethod: m, Configured: m.UUID == cfg, Current: m.UUID == cur}
			if m.ServerPasskey() {
				row.Orphan = !s.serverPasskeyExists(m.CredentialID)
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
	cards, off := s.newMethodCards(r, passwords, keys, backup != nil, s.serverPasskeysFree(ms))
	if k := s.backgroundOff(ds.DBName); k != "" {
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
		"Methods": rows, "Backup": backup, "Passwords": passwords, "Keys": keys,
		"MaxPasswords": store.MaxPasswords, "MaxKeys": store.MaxWebAuthn, "MaxLabel": store.MaxLabelLength,
		"WebAuthn": s.webauthn != nil, "MinLen": store.MinPasswordLen,
		"Dialog": q.Get("dialog"), "DialogError": methodErrorKey(q.Get("error")),
		"NewCards": cards, "NewOff": off, "NewKinds": newMethodKinds, "NewStep": newMethodStep(q.Get("dialog")),
		"Signal": signal, "Background": cfg != "", "ConfigFile": s.cfg.ConfigFile,
		"Recovery": s.recovering(r, ds),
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

// serverPasskeyExists reports whether credID is a passkey of the server
// login.
func (s *Server) serverPasskeyExists(credID []byte) bool {
	if s.passkeys == nil {
		return false
	}
	_, ok := s.passkeys.ByCredential(credID)
	return ok
}

// serverPasskeysFree counts the server login's passkeys that do not open
// the database yet (ms are its unlock methods).
func (s *Server) serverPasskeysFree(ms []db.UnlockMethod) int {
	if s.webauthn == nil || s.passkeys == nil {
		return 0
	}
	return len(s.serverSlotsFree(ms).creds)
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
		if s.passkeys == nil || s.passkeys.Count() == 0 {
			off["server-passkey"] = pr.T("methods.new.server-passkey.none")
		} else {
			off["server-passkey"] = pr.T("methods.error.serverpasskey_all")
		}
	}
	if backup {
		off["backup-code"] = pr.T("methods.new.backup.exists")
	}
	var cards []purposeCard
	for _, k := range newMethodKinds {
		cards = append(cards, purposeCard{ID: k, Title: "methods.new." + k, Help: "methods.new." + k + ".help",
			Href: "?dialog=newmethod-" + k, Off: off[k]})
	}
	return cards, off
}

var methodNotices = map[string]bool{"added": true, "removed": true, "renamed": true, "password": true,
	"rekeyed": true, "codeused": true, "background_on": true, "background_off": true, "background_off_password": true,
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
	"label": true, "toomany": true, "last": true, "configured": true, "notpassword": true,
	"background": true, "rekey_password": true, "ratelimit": true,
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
	sep := "?"
	if strings.Contains(back, "?") {
		sep = "&"
	}
	http.Redirect(w, r, back+sep+query, http.StatusSeeOther)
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

// confirmedAt is confirmed for a form without a dialog of its own: outside
// the window it returns to page, which asks to authenticate.
func (s *Server) confirmedAt(w http.ResponseWriter, r *http.Request, page string) bool {
	if dbSession(r).Confirmed() {
		return true
	}
	sep := "?"
	if strings.Contains(page, "?") {
		sep = "&"
	}
	http.Redirect(w, r, page+sep+"reauth=1", http.StatusSeeOther)
	return false
}

// recovering reports whether the session was opened with the backup code
// and that code is still the only way in its user has shown (session
// SetRecovery).
func (s *Server) recovering(r *http.Request, ds *session.Session) bool {
	id := ds.Recovery()
	if id == "" {
		return false
	}
	_, err := ds.Handle.Method(r.Context(), id)
	return err == nil
}

// mayAdd reports whether the session may add an unlock method or set a new
// password: after a recent authentication, or while recovering, without a
// time limit. Someone who lost every other method could not authenticate
// again and would be locked out for good.
func (s *Server) mayAdd(r *http.Request, ds *session.Session) bool {
	return ds.Confirmed() || s.recovering(r, ds)
}

// confirmedToAdd is confirmed for what mayAdd covers.
func (s *Server) confirmedToAdd(w http.ResponseWriter, r *http.Request) bool {
	return s.recovering(r, dbSession(r)) || s.confirmed(w, r)
}

// recovered ends the recovery of a session opened with the backup code,
// after its user added or used another unlock method: the code has done its
// work and is deleted. Should that fail, it stays valid.
func (s *Server) recovered(r *http.Request, ds *session.Session) {
	id := ds.Recovery()
	if id == "" {
		return
	}
	// The new method is stored: deleting the code must not depend on
	// whether the browser still waits.
	if err := ds.Handle.RetireBackupCode(context.WithoutCancel(r.Context()), id); err != nil {
		s.log.Error("deleting the used backup code failed: it stays valid", "db", ds.DBName, "err", err)
		return
	}
	ds.SetRecovery("")
	s.log.Info("backup code used and deleted", "db", ds.DBName, "ip", clientIP(r))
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
	case errors.Is(err, store.ErrLastPassword):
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
// first.
func (s *Server) authStatus(w http.ResponseWriter, r *http.Request) {
	s.writeJSON(w, http.StatusOK, map[string]bool{"confirmed": dbSession(r).Confirmed()})
}

// confirmPassword authenticates the session again with a password of the
// database. From JavaScript (X-CSRF-Token) it answers JSON; a form
// returns to the page it came from.
func (s *Server) confirmPassword(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	js := r.Header.Get("X-CSRF-Token") != ""
	fail := func(status int, key string) {
		if js {
			s.jsonError(w, r, status, "methods.error."+key)
			return
		}
		back := backPath(r.PostFormValue("back"), ds.DBName)
		sep := "?"
		if strings.Contains(back, "?") {
			sep = "&"
		}
		http.Redirect(w, r, back+sep+"reauth=1&reauth_error="+key, http.StatusSeeOther)
	}
	// Counted before the (slow) check, as for the logins.
	if !s.keyLimit.Take(ds.ID) {
		fail(http.StatusTooManyRequests, "ratelimit")
		return
	}
	pw := []byte(r.PostFormValue("password"))
	defer clear(pw)
	kr, err := ds.Handle.Unlock(r.Context(), pw)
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
	ds.Confirm()
	s.recovered(r, ds)
	if js {
		s.writeJSON(w, http.StatusOK, map[string]bool{"confirmed": true})
		return
	}
	http.Redirect(w, r, backPath(r.PostFormValue("back"), ds.DBName), http.StatusSeeOther)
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
	if !s.confirmedToAdd(w, r) {
		return
	}
	ds := dbSession(r)
	pw, bad := newPassword(r)
	if bad != "" {
		s.failBack(w, r, bad)
		return
	}
	defer clear(pw)
	if _, err := ds.Handle.AddPassword(r.Context(), ds.Keyring(), r.PostFormValue("label"), pw); err != nil {
		s.methodError(w, r, err)
		return
	}
	s.recovered(r, ds)
	s.log.Info("unlock method added", "db", ds.DBName, "type", vault.SlotPassword, "ip", clientIP(r))
	s.methodsBack(w, r, "notice=added")
}

func (s *Server) changeMethodPassword(w http.ResponseWriter, r *http.Request) {
	if !s.confirmedToAdd(w, r) {
		return
	}
	ds := dbSession(r)
	pw, bad := newPassword(r)
	if bad != "" {
		s.failBack(w, r, bad)
		return
	}
	defer clear(pw)
	if err := ds.Handle.ChangePassword(r.Context(), ds.Keyring(), r.PathValue("id"), pw); err != nil {
		s.methodError(w, r, err)
		return
	}
	s.dbs.EndMethod(ds.DBName, r.PathValue("id"), ds.ID, "password changed")
	s.recovered(r, ds)
	s.log.Info("database password changed", "db", ds.DBName, "ip", clientIP(r))
	s.methodsBack(w, r, "notice=password")
}

func (s *Server) renameMethod(w http.ResponseWriter, r *http.Request) {
	if !s.confirmed(w, r) {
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
	if !s.confirmed(w, r) {
		return
	}
	ds := dbSession(r)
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
	if !s.confirmedToAdd(w, r) {
		return
	}
	ds := dbSession(r)
	code, err := ds.Handle.GenerateBackupCode(r.Context(), ds.Keyring())
	if err != nil {
		s.methodError(w, r, err)
		return
	}
	s.recovered(r, ds) // the new code replaced the used one
	s.log.Info("backup code generated", "db", ds.DBName, "ip", clientIP(r))
	s.renderMethods(w, r, http.StatusOK, &page{Notice: "methods.notice.backup", Data: map[string]any{"NewCode": code}})
}

// rekey replaces the data key; the password typed with it is the only
// unlock method kept.
func (s *Server) rekey(w http.ResponseWriter, r *http.Request) {
	if !s.confirmed(w, r) {
		return
	}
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
