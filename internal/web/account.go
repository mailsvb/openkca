package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/mailsvb/openkca/internal/auth"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/vault"
)

// The profile of who is signed in: account, sign-in methods and sessions.
// The methods are listed and changed as the unlock methods of a database
// are (methods.go, with the same templates and scripts): a password,
// passkeys, security keys and a backup code. Only the administrator changes
// usernames, their own too, in the table of users. A signed-in browser alone changes none of
// this: each change needs an approval of its own (package approval), given
// with the password, a passkey or a security key of the account.

// profileBase is where the profile's actions are, as dbPath is for those of
// a database.
const profileBase = "/profile"

// The IDs of the sign-in methods there is at most one of; the others have
// the random ID of their key.
const (
	idPassword   = "password"
	idBackupCode = "backup-code"
)

// actUsername is changing the administrator's own username. The other
// changes are named as those of a database (approvals.go).
const actUsername = "username"

// profileNotices are the messages of /profile?notice=.
var profileNotices = map[string]string{
	"password": "account.notice.password",
	"added":    "logins.notice.added",
	"removed":  "logins.notice.removed",
	"renamed":  "logins.notice.renamed",
	"ended":    "sessions.notice.ended",
}

// accountMethods lists what a user signs in with as unlock methods, in the
// order added.
func (s *Server) accountMethods(r *http.Request, u auth.User) []db.UnlockMethod {
	p := s.printer(r)
	var ms []db.UnlockMethod
	if u.PasswordHash != "" {
		ms = append(ms, db.UnlockMethod{UUID: idPassword, Type: vault.SlotPassword, Label: p.T("methods.type.password"),
			Created: u.PasswordSet, LastUsed: u.PasswordUsed})
	}
	for i := range u.Keys {
		ms = append(ms, keyMethod(&u.Keys[i]))
	}
	if u.BackupCode != nil {
		ms = append(ms, db.UnlockMethod{UUID: idBackupCode, Type: vault.SlotBackupCode, Label: p.T("methods.type.backup_code"),
			Created: u.BackupCode.Created})
	}
	return ms
}

func keyMethod(k *auth.Passkey) db.UnlockMethod {
	m := db.UnlockMethod{UUID: k.ID, Type: vault.SlotPasskey, Label: k.Label, Created: k.Created, LastUsed: k.LastUsed}
	if k.SecurityKey() {
		m.Type = vault.SlotSecurityKey
	}
	return m
}

// sortedMethods puts methods in the order of their types.
func sortedMethods(ms []db.UnlockMethod) []db.UnlockMethod {
	slices.SortStableFunc(ms, func(a, b db.UnlockMethod) int {
		return slices.Index(vault.SlotTypes, a.Type) - slices.Index(vault.SlotTypes, b.Type)
	})
	return ms
}

// accountMethodKinds are the kinds the profile's Create overlay offers.
var accountMethodKinds = []string{"password", "passkey", "security-key", "backup-code"}

// accountRows lists what a user signs in with for a page.
func (s *Server) accountRows(r *http.Request, u auth.User) []methodRow {
	ms := sortedMethods(s.accountMethods(r, u))
	var rows []methodRow
	for _, m := range ms {
		rows = append(rows, methodRow{UnlockMethod: m, Last: s.lastLogin(ms, &m), Fixed: m.UUID == idPassword || m.UUID == idBackupCode,
			Unknown: m.UUID == idPassword && m.LastUsed.IsZero() && u.LastLogin.After(m.Created)})
	}
	return rows
}

// methodsOfAccount is methodsData for the profile.
func (s *Server) methodsOfAccount(r *http.Request, u auth.User) map[string]any {
	ss, pr := serverSession(r), s.printer(r)
	rows := s.accountRows(r, u)
	for i := range rows {
		m := &rows[i]
		m.Current = ss.Passkey == m.UUID || ss.Passkey == "" && ss.Method == "password" && m.UUID == idPassword
	}
	off := map[string]string{}
	for _, k := range []string{"passkey", "security-key"} {
		switch {
		case s.webauthn == nil:
			off[k] = pr.T("methods.webauthn.off")
		case len(u.Keys) >= auth.MaxPasskeys:
			off[k] = pr.T("passkeys.error.toomany")
		}
	}
	if u.PasswordHash != "" {
		off["password"] = pr.T("logins.new.password.exists")
	}
	if u.BackupCode != nil {
		off["backup-code"] = pr.T("logins.new.backup.exists")
	}
	var cards []purposeCard
	helps := map[string]string{}
	for _, k := range accountMethodKinds {
		help := "logins.new." + k + ".help"
		helps[k] = help
		cards = append(cards, purposeCard{ID: k, Title: "methods.new." + k, Help: help, Href: "?dialog=newmethod-" + k, Off: off[k]})
	}
	q := r.URL.Query()
	return map[string]any{
		"Base": profileBase, "Texts": "logins", "Approval": q.Get("approval"), "CodeFile": "openkca-" + u.Username + "-backup-code.txt",
		"Methods": rows, "MinLen": auth.MinPassword, "MaxLabel": auth.MaxPasskeyLabel, "LastPassword": u.PasswordHash != "",
		"MethodDialog": q.Get("dialog"), "MethodError": methodErrorKey(q.Get("error")),
		"NewCards": cards, "NewOff": off, "KindHelp": helps, "NewKinds": accountMethodKinds, "NewStep": newMethodStep(q.Get("dialog")),
	}
}

// profile shows the profile; ?dialog= opens one of its dialogs.
func (s *Server) profile(w http.ResponseWriter, r *http.Request) {
	s.renderProfile(w, r, http.StatusOK, map[string]any{}, profileNotices[r.URL.Query().Get("notice")])
}

func (s *Server) renderProfile(w http.ResponseWriter, r *http.Request, status int, data map[string]any, notice string) {
	a := s.currentUser(r)
	for k, v := range s.methodsOfAccount(r, a) {
		if data[k] == nil {
			data[k] = v
		}
	}
	data["User"] = s.userRow(a)
	data["Confirm"] = s.confirmDialog(r)
	if s.webauthn != nil {
		// Every view brings the password manager up to date: which
		// passkeys there still are, and what the account is called.
		data["Signal"] = signalJSON(s.serverSignal(a))
		data["UserSignal"] = s.userSignal(a)
	}
	rows := s.sessionRows(r, a.ID)
	data["Sessions"], data["Others"] = rows, len(rows)-1
	data["Idle"], data["Max"] = shortDuration(s.cfg.IdleTimeout), shortDuration(s.cfg.MaxSession)
	s.render(w, r, status, "account", &page{Title: "account.title", Notice: notice, Data: data})
}

// userSignal tells the browser's Signal API what an account is called.
func (s *Server) userSignal(u auth.User) string {
	b, _ := json.Marshal(protocol.NewSignalCurrentUserDetails(s.cfg.WebAuthn.RPID, s.serverUser(u)))
	return string(b)
}

// profileBack returns to the profile with a notice, or with an error and
// the dialog (field dialog) it belongs to.
func profileBack(w http.ResponseWriter, r *http.Request, query string) {
	http.Redirect(w, r, profileBase+"?"+query, http.StatusSeeOther)
}

// dialogQuery is the dialog a form was sent from (field dialog), as a
// query to open it again, "" for none.
func dialogQuery(r *http.Request) string {
	if d := r.PostFormValue("dialog"); d != "" && strings.Trim(d, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_") == "" {
		return "dialog=" + d + "&"
	}
	return ""
}

func (s *Server) profileFail(w http.ResponseWriter, r *http.Request, key string) {
	profileBack(w, r, dialogQuery(r)+"error="+key)
}

// loginError maps an error of the account store to the page, or fails the
// request.
func (s *Server) loginError(w http.ResponseWriter, r *http.Request, err error) {
	key := map[error]string{auth.ErrPasskeyLabel: "label", auth.ErrPasskeyDuplicate: "duplicate", auth.ErrPasskeyTooMany: "toomany"}
	for e, k := range key {
		if errors.Is(err, e) {
			s.profileFail(w, r, k)
			return
		}
	}
	switch {
	case errors.Is(err, auth.ErrLastLogin):
		s.profileFail(w, r, "last_login")
	case errors.Is(err, auth.ErrNoPasskey):
		http.NotFound(w, r)
	default:
		s.fail(w, r, err)
	}
}

// confirmDialog is what the authentication dialog of a page shows that
// changes accounts ("reauthdialog").
type confirmDialog struct {
	Base, Here, HereURI string
	Open                bool
	Error               string // a message key
	Approve, Text       string // the action, and what it does
	Password, Keys      bool   // what the user can confirm with
}

func (s *Server) confirmDialog(r *http.Request) *confirmDialog {
	u, q := s.currentUser(r), r.URL.Query()
	d := &confirmDialog{Base: profileBase, Here: r.URL.EscapedPath(), HereURI: hereURI(r),
		Password: u.PasswordHash != "", Keys: s.hasPasskey(r)}
	if r.Method != http.MethodGet {
		if d.Here = profileBase; strings.HasPrefix(r.URL.Path, "/users") || r.URL.Path == profileBase+"/username" {
			d.Here = "/users"
		}
		d.HereURI = d.Here
		return d
	}
	if a := q.Get("approve"); q.Get("reauth") != "" && a != "" {
		// Nothing to ask for what is gone.
		d.Text = s.describeChange(r, a)
		d.Open, d.Approve = d.Text != "", a
		if e := q.Get("reauth_error"); strings.HasPrefix(e, "login.error.") {
			d.Error = e
		}
		// The dialog that waits for the approval, with its row, opens again.
		back := url.Values{}
		for _, k := range []string{"row", "dialog"} {
			if v := q.Get(k); v != "" {
				back.Set(k, v)
			}
		}
		if d.HereURI = r.URL.EscapedPath(); len(back) > 0 {
			d.HereURI += "?" + back.Encode()
		}
	}
	return d
}

// accountApproved uses up the approval of action that came with the
// request. Without one the user is sent back to page to give it (with
// JavaScript it is asked before sending).
func (s *Server) accountApproved(w http.ResponseWriter, r *http.Request, action, page string) bool {
	if serverSession(r).TakeApproval(r.PostFormValue("approval"), action) {
		return true
	}
	http.Redirect(w, r, withQuery(page, dialogQuery(r)+approveQuery(action)), http.StatusSeeOther)
	return false
}

// profileAuthStatus tells the page what an action is that needs an
// approval, as authStatus does in a database.
func (s *Server) profileAuthStatus(w http.ResponseWriter, r *http.Request) {
	text := s.describeChange(r, r.URL.Query().Get("approve"))
	if text == "" {
		s.jsonError(w, r, http.StatusNotFound, "methods.error.approve")
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"confirmed": false, "text": text, "key": serverSession(r).Passkey != "" && s.hasPasskey(r)})
}

// profileAuth approves the action in the field approve with the account's
// password. From JavaScript (X-CSRF-Token) it answers JSON; a form returns
// to the page it came from (field back) with the approval.
func (s *Server) profileAuth(w http.ResponseWriter, r *http.Request) {
	js := r.Header.Get("X-CSRF-Token") != ""
	action := r.PostFormValue("approve")
	back := safeNext(r.PostFormValue("back"), "/")
	if back == "" {
		back = profileBase
	}
	fail := func(status int, key string) {
		if js {
			s.jsonError(w, r, status, key)
			return
		}
		http.Redirect(w, r, withQuery(back, approveQuery(action)+"&reauth_error="+key), http.StatusSeeOther)
	}
	what := s.describeChange(r, action)
	if what == "" {
		fail(http.StatusNotFound, "methods.error.approve")
		return
	}
	pw := []byte(r.PostFormValue("password"))
	defer clear(pw)
	if key, status := s.checkPassword(r, pw); key != "" {
		if key == "login.error.password" {
			s.log.Warn("changing an account refused: wrong password", "change", action, "ip", clientIP(r))
			s.auditServerFailure(r, "server.approve", what+" (password)")
		}
		fail(status, key)
		return
	}
	token, ok := s.approveChange(r, action, what+" (password)")
	switch {
	case !ok:
		fail(http.StatusInternalServerError, "error.internal")
	case js:
		s.writeJSON(w, http.StatusOK, map[string]any{"confirmed": true, "approval": token})
	default:
		http.Redirect(w, r, withQuery(back, "approval="+token), http.StatusSeeOther)
	}
}

// approveChange gives an approval. One that cannot be recorded is not
// given.
func (s *Server) approveChange(r *http.Request, action, detail string) (token string, ok bool) {
	if err := s.auditServer(r.Context(), "server.approve", detail); err != nil {
		return "", false
	}
	return serverSession(r).Approve(action), true
}

// changeUsername changes the name the administrator signs in with, from the
// row menu of their account in the table of users.
func (s *Server) changeUsername(w http.ResponseWriter, r *http.Request) {
	typed := strings.TrimSpace(r.PostFormValue("username"))
	u := s.currentUser(r)
	refuse := func(status int, key string) { s.renameRefused(w, r, status, u, typed, key) }
	name, ok := auth.ValidUsername(typed)
	if !ok {
		refuse(http.StatusUnprocessableEntity, "account.error.username")
		return
	}
	if name != u.Username && s.nameTaken(name, u.ID) {
		refuse(http.StatusConflict, "users.error.taken")
		return
	}
	if !s.accountApproved(w, r, actUsername, userDialogPage(u.ID, "rename")) {
		return
	}
	old := u.Username
	if name != old {
		detail := old + " → " + name
		if err := s.auditServer(r.Context(), "server.username_change", detail); err != nil {
			s.fail(w, r, err)
			return
		}
		if err := s.users.SetUsername(u.ID, name); err != nil {
			s.auditServerFailure(r, "server.username_change", detail)
			s.fail(w, r, err)
			return
		}
		s.log.Info("administrator's username changed", "from", old, "to", name, "ip", clientIP(r))
	}
	usersDone(w, r, "renamed")
}

// newAccountPassword reads the two new-password fields and hashes the
// password. It answers the request and returns false when they are no good.
func newAccountPassword(r *http.Request) (pw []byte, bad string) {
	pw, again := []byte(r.PostFormValue("password")), []byte(r.PostFormValue("password2"))
	defer clear(again)
	switch {
	case !bytes.Equal(pw, again):
		clear(pw)
		return nil, "mismatch"
	case len(pw) < auth.MinPassword:
		clear(pw)
		return nil, "short"
	}
	return pw, ""
}

// setPassword sets a password, a new one or in place of the one there is,
// and signs the user out in every other browser: whoever knew the old one
// must not stay signed in.
func (s *Server) setPassword(w http.ResponseWriter, r *http.Request) {
	change := r.PathValue("id") != ""
	u := s.currentUser(r)
	action, notice := actAddPassword, "added"
	if change {
		action, notice = methodAction(idPassword, "password"), "password"
	}
	switch {
	case change && (r.PathValue("id") != idPassword || u.PasswordHash == ""):
		http.NotFound(w, r)
		return
	case !change && u.PasswordHash != "":
		s.profileFail(w, r, "haspassword")
		return
	}
	pw, bad := newAccountPassword(r)
	if bad != "" {
		s.profileFail(w, r, bad)
		return
	}
	defer clear(pw)
	if !s.accountApproved(w, r, action, profileBase) {
		return
	}
	if err := s.auditServer(r.Context(), "server.password_change", ""); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.users.SetPasswordHash(u.ID, auth.HashPassword(pw)); err != nil {
		s.auditServerFailure(r, "server.password_change", "")
		s.fail(w, r, err)
		return
	}
	n := s.endOthers(r, "password changed", func(*auth.ServerSession) bool { return true })
	s.log.Info("password changed", "username", u.Username, "ip", clientIP(r), "sessions_ended", n)
	profileBack(w, r, "notice="+notice)
}

// endOthers signs who is signed in out of those other browsers f picks.
func (s *Server) endOthers(r *http.Request, reason string, f func(*auth.ServerSession) bool) int {
	cur := serverSession(r)
	return s.auth.EndWhere(reason, func(ss *auth.ServerSession) bool { return ss.User == cur.User && ss.ID != cur.ID && f(ss) })
}

// accountBackupCode makes a backup code, in place of the one there is, and
// shows it once.
func (s *Server) accountBackupCode(w http.ResponseWriter, r *http.Request) {
	if !s.accountApproved(w, r, actBackupCode, profileBase) {
		return
	}
	u, detail := s.currentUser(r), "created"
	if u.BackupCode != nil {
		detail = "replaced"
	}
	if err := s.auditServer(r.Context(), "server.backup_code", detail); err != nil {
		s.fail(w, r, err)
		return
	}
	code, err := s.users.NewBackupCode(u.ID)
	if err != nil {
		s.auditServerFailure(r, "server.backup_code", detail)
		s.fail(w, r, err)
		return
	}
	s.endRecovery(r)
	s.log.Info("backup code of an account "+detail, "username", u.Username, "ip", clientIP(r))
	s.renderProfile(w, r, http.StatusOK, map[string]any{"NewCode": code}, "methods.notice.backup")
}

// endRecovery ends the user's sessions that began with a backup code: it is
// no longer valid.
func (s *Server) endRecovery(r *http.Request) {
	s.endOthers(r, "backup code replaced", func(ss *auth.ServerSession) bool { return ss.Recovery != "" })
}

// accountRename gives a passkey or security key another name.
func (s *Server) accountRename(w http.ResponseWriter, r *http.Request) {
	u, id := s.currentUser(r), r.PathValue("id")
	k, ok := u.Key(id)
	if !ok {
		http.NotFound(w, r)
		return
	}
	label, ok := auth.ValidPasskeyLabel(r.PostFormValue("label"))
	if !ok {
		s.profileFail(w, r, "label")
		return
	}
	if !s.accountApproved(w, r, methodAction(id, "rename"), profileBase) {
		return
	}
	if err := s.passkeys.Rename(u.ID, id, label); err != nil {
		s.loginError(w, r, err)
		return
	}
	s.auditServer(r.Context(), "server.passkey_rename", fmt.Sprintf("%q → %q", k.Label, label))
	profileBack(w, r, "notice=renamed")
}

// accountRemove removes one of the sign-in methods and signs out who used
// it in other browsers: it may be on a lost device.
func (s *Server) accountRemove(w http.ResponseWriter, r *http.Request) {
	u, id := s.currentUser(r), r.PathValue("id")
	ms := s.accountMethods(r, u)
	i := slices.IndexFunc(ms, func(m db.UnlockMethod) bool { return m.UUID == id })
	if i < 0 {
		s.log.Info("removing a sign-in method: not found", "id", id, "ip", clientIP(r))
		http.NotFound(w, r)
		return
	}
	if s.lastLogin(ms, &ms[i]) {
		s.profileFail(w, r, "last_login")
		return
	}
	if !s.accountApproved(w, r, methodAction(id, "remove"), profileBase) {
		return
	}
	var event, detail string
	var run func() error
	switch id {
	case idPassword:
		event = "server.password_remove"
		run = func() error {
			err := s.users.RemovePassword(u.ID)
			if err == nil {
				s.endOthers(r, "password removed", func(ss *auth.ServerSession) bool { return ss.Method == "password" })
			}
			return err
		}
	case idBackupCode:
		event = "server.backup_code_remove"
		run = func() error {
			err := s.users.RemoveBackupCode(u.ID)
			if err == nil {
				s.endRecovery(r)
			}
			return err
		}
	default:
		event, detail = "server.passkey_remove", ms[i].Label
		run = func() error {
			removed, err := s.passkeys.Remove(u.ID, id)
			for _, k := range removed {
				s.endPasskey(k, serverSession(r).ID)
			}
			return err
		}
	}
	if err := s.auditServer(r.Context(), event, detail); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := run(); err != nil {
		s.auditServerFailure(r, event, detail)
		s.loginError(w, r, err)
		return
	}
	s.log.Info("sign-in method removed", "username", u.Username, "type", ms[i].Type, "label", ms[i].Label, "ip", clientIP(r))
	profileBack(w, r, "notice=removed")
}

// describeChange tells what a change is, for the user who approves it and
// for the audit log, "" for one that does not exist or is not for who is
// signed in.
func (s *Server) describeChange(r *http.Request, action string) string {
	u, p := s.currentUser(r), s.printer(r)
	if u.Admin() {
		if what := s.describeUserChange(r, action); what != "" {
			return what
		}
	}
	switch action {
	case actUsername:
		if !u.Admin() {
			return ""
		}
		return p.T("approve.account.username")
	case actAddPassword:
		return p.T("approve.account.password")
	case actBackupCode:
		return p.T("approve.backup_code")
	case actAddKey:
		return p.T("approve.account.key")
	}
	id, what, found := strings.Cut(strings.TrimPrefix(action, methodPrefix), "/")
	if !found || !strings.HasPrefix(action, methodPrefix) {
		return ""
	}
	ms := s.accountMethods(r, u)
	i := slices.IndexFunc(ms, func(m db.UnlockMethod) bool { return m.UUID == id })
	if i < 0 {
		return ""
	}
	_, isKey := u.Key(id)
	switch {
	case what == "remove":
		return p.T("approve.account.remove", ms[i].Label)
	case what == "password" && id == idPassword:
		return p.T("approve.account.password")
	case what == "rename" && isKey:
		return p.T("approve.account.rename", ms[i].Label)
	}
	return ""
}

// profileConfirmBegin starts the approval of one change with a passkey or
// security key of the account.
func (s *Server) profileConfirmBegin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !s.hasPasskey(r) {
		s.jsonError(w, r, http.StatusNotFound, "passkeys.error.none")
		return
	}
	action := r.PostFormValue("approve")
	if s.describeChange(r, action) == "" {
		s.jsonError(w, r, http.StatusNotFound, "methods.error.approve")
		return
	}
	if s.srvLimit.Blocked(clientKey(r)) {
		s.jsonError(w, r, http.StatusTooManyRequests, "login.error.ratelimit")
		return
	}
	s.checkOrigin(r, "confirm")
	opts, data, err := s.webauthn.BeginLogin(s.serverUser(s.currentUser(r)), webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		s.log.Error("confirming a change with a passkey", logAttrs([]any{"ip", ip}, webauthnErrAttrs(err))...)
		s.jsonError(w, r, http.StatusInternalServerError, "passkeys.error.webauthn")
		return
	}
	s.ceremonies.put(ceremonyKey(serverSession(r).ID, "server-confirm", ""), &ceremony{data: *data, approve: action})
	s.writeJSON(w, http.StatusOK, opts)
}

// profileConfirmFinish checks the assertion and answers with the approval,
// which allows the change once.
func (s *Server) profileConfirmFinish(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	ce := s.ceremonies.take(ceremonyKey(serverSession(r).ID, "server-confirm", ""))
	if ce == nil || !s.hasPasskey(r) {
		s.jsonError(w, r, http.StatusBadRequest, "methods.error.expired")
		return
	}
	what := s.describeChange(r, ce.approve)
	if what == "" { // the passkey to remove is gone
		s.jsonError(w, r, http.StatusNotFound, "methods.error.approve")
		return
	}
	if !s.srvLimit.Take(clientKey(r)) {
		s.jsonError(w, r, http.StatusTooManyRequests, "login.error.ratelimit")
		return
	}
	k, parsed, err := s.verifyConfirmation(r, ce)
	if err != nil {
		s.log.Warn("confirming a change with a passkey failed", logAttrs([]any{"change", ce.approve, "ip", ip}, webauthnErrAttrs(err))...)
		s.auditServerFailure(r, "server.approve", what+" (passkey)")
		s.passkeyRefused(w, r, parsed, "passkeys.error.assertion")
		return
	}
	s.srvLimit.Forgive(clientKey(r))
	token, ok := s.approveChange(r, ce.approve, fmt.Sprintf("%s (%s)", what, keyText(&k)))
	if !ok {
		s.jsonError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]string{"approval": token, "redirect": profileBase})
}

// keyText names a passkey or security key for the logs.
func keyText(k *auth.Passkey) string {
	if k.SecurityKey() {
		return fmt.Sprintf("security key %q", k.Label)
	}
	return fmt.Sprintf("passkey %q", k.Label)
}

// verifyConfirmation checks the assertion of a confirmation and returns
// the passkey used, and the response whenever it could be read.
func (s *Server) verifyConfirmation(r *http.Request, ce *ceremony) (auth.Passkey, *protocol.ParsedCredentialAssertionData, error) {
	body, err := readBody(r)
	if err != nil {
		return auth.Passkey{}, nil, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		return auth.Passkey{}, nil, err
	}
	cred, err := s.webauthn.ValidateLogin(s.serverUser(s.currentUser(r)), ce.data, parsed)
	if err != nil {
		return auth.Passkey{}, parsed, err
	}
	k, ok := s.passkeys.ByCredential(cred.ID)
	if !ok {
		return auth.Passkey{}, parsed, errors.New("the passkey was removed meanwhile")
	}
	s.passkeyUsed(r, &k, cred)
	return k, parsed, nil
}
