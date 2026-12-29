package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/mailsvb/openkca/internal/auth"
)

// The profile of who is signed in: username, password, passkeys and
// sessions. Only the administrator changes usernames, their own here. A
// signed-in browser alone changes nothing of the first three:
// each change needs the current password, or a passkey of the server login
// used for just that change (package approval).

// The changes a passkey can approve.
const (
	actUsername      = "username"
	actPassword      = "password"
	actPasskeyAdd    = "passkey-add"
	actPasskeyRemove = "passkey-remove:" // and the passkey's ID
)

// profileNotices are the messages of /profile?notice=.
var profileNotices = map[string]string{
	"username":        "account.notice.username",
	"password":        "account.notice.password",
	"passkey-added":   "passkeys.notice.added",
	"passkey-removed": "passkeys.notice.removed",
	"ended":           "sessions.notice.ended",
}

// profile shows the profile; ?dialog= opens one of its dialogs.
func (s *Server) profile(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	s.renderProfile(w, r, http.StatusOK, map[string]any{"Dialog": q.Get("dialog")}, profileNotices[q.Get("notice")])
}

// profileRefused shows the profile again after a change that was refused:
// its dialog is open and says why.
func (s *Server) profileRefused(w http.ResponseWriter, r *http.Request, status int, dialog, key string, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	data["Dialog"], data["DialogError"] = dialog, key
	s.renderProfile(w, r, status, data, "")
}

func (s *Server) renderProfile(w http.ResponseWriter, r *http.Request, status int, data map[string]any, notice string) {
	a := s.currentUser(r)
	data["Account"] = a
	if data["Username"] == nil {
		data["Username"] = a.Username
	}
	data["MaxUsername"], data["MaxLabel"], data["MinPassword"] = auth.MaxUsername, auth.MaxPasskeyLabel, auth.MinPassword
	data["WebAuthn"], data["Confirm"] = s.webauthn != nil, s.hasPasskey(r)
	if s.passkeys != nil {
		data["Passkeys"] = s.passkeys.List(a.ID)
		if s.webauthn != nil {
			// Every view brings the password manager up to date: which
			// passkeys there still are, and what the account is called.
			data["Signal"] = signalJSON(s.serverSignal(a))
			if b, err := json.Marshal(protocol.NewSignalCurrentUserDetails(s.cfg.WebAuthn.RPID, s.serverUser(a))); err == nil {
				data["UserSignal"] = string(b)
			}
		}
	}
	rows := s.sessionRows(r, a.ID)
	data["Sessions"], data["Others"] = rows, len(rows)-1
	data["Idle"], data["Max"] = shortDuration(s.cfg.IdleTimeout), shortDuration(s.cfg.MaxSession)
	s.render(w, r, status, "account", &page{Title: "account.title", Notice: notice, Data: data})
}

// accountConfirmed checks that the request comes with a confirmation of action:
// the approval a passkey gave for it, else the current password. It
// returns "" or the message key and HTTP status of the failure.
func (s *Server) accountConfirmed(r *http.Request, action string) (string, int) {
	if token := r.PostFormValue("approval"); token != "" {
		if serverSession(r).TakeApproval(token, action) {
			return "", http.StatusOK
		}
		return "account.error.approval", http.StatusForbidden
	}
	pw := []byte(r.PostFormValue("password"))
	defer clear(pw)
	key, status := s.checkPassword(r, pw)
	if key == "login.error.password" {
		s.log.Warn("changing the account refused: wrong password", "change", action, "ip", clientIP(r))
	}
	return key, status
}

// changeUsername changes the name the administrator signs in with.
func (s *Server) changeUsername(w http.ResponseWriter, r *http.Request) {
	typed := strings.TrimSpace(r.PostFormValue("username"))
	refuse := func(status int, key string) {
		s.profileRefused(w, r, status, "username", key, map[string]any{"Username": typed})
	}
	name, ok := auth.ValidUsername(typed)
	if !ok {
		refuse(http.StatusUnprocessableEntity, "account.error.username")
		return
	}
	u := s.currentUser(r)
	if name != u.Username && s.nameTaken(name, u.ID) {
		refuse(http.StatusConflict, "users.error.taken")
		return
	}
	if key, status := s.accountConfirmed(r, actUsername); key != "" {
		refuse(status, key)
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
	http.Redirect(w, r, "/profile?notice=username", http.StatusSeeOther)
}

// changePassword sets a new password and signs the user out in every other browser:
// whoever knew the old one must not stay signed in.
func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	pw, again := []byte(r.PostFormValue("new_password")), []byte(r.PostFormValue("new_password2"))
	defer clear(pw)
	defer clear(again)
	refuse := func(status int, key string) { s.profileRefused(w, r, status, "password", key, nil) }
	switch {
	case len(pw) < auth.MinPassword:
		refuse(http.StatusUnprocessableEntity, "account.error.short")
		return
	case !bytes.Equal(pw, again):
		refuse(http.StatusUnprocessableEntity, "account.error.mismatch")
		return
	}
	if key, status := s.accountConfirmed(r, actPassword); key != "" {
		refuse(status, key)
		return
	}
	if err := s.auditServer(r.Context(), "server.password_change", ""); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.users.SetPasswordHash(serverSession(r).User, auth.HashPassword(pw)); err != nil {
		s.auditServerFailure(r, "server.password_change", "")
		s.fail(w, r, err)
		return
	}
	cur := serverSession(r)
	n := s.auth.EndWhere("password changed", func(ss *auth.ServerSession) bool { return ss.User == cur.User && ss.ID != cur.ID })
	s.log.Info("password changed", "username", s.currentUser(r).Username, "ip", clientIP(r), "sessions_ended", n)
	http.Redirect(w, r, "/profile?notice=password", http.StatusSeeOther)
}

// describeChange names a change for the audit log, "" for one that does not
// exist or is not for who is signed in.
func (s *Server) describeChange(r *http.Request, action string) string {
	u := s.currentUser(r)
	if what := s.describeUserChange(action); what != "" && u.Admin() {
		return what
	}
	switch action {
	case actUsername:
		if !u.Admin() {
			return ""
		}
		return "change the username"
	case actPassword:
		return "change the password"
	case actPasskeyAdd:
		return "add a passkey"
	}
	if id, ok := strings.CutPrefix(action, actPasskeyRemove); ok {
		for _, k := range s.passkeys.List(u.ID) {
			if k.ID == id {
				return fmt.Sprintf("remove the passkey %q", k.Label)
			}
		}
	}
	return ""
}

// profileConfirmBegin starts the confirmation of one change with a passkey
// of the server login.
func (s *Server) profileConfirmBegin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !s.hasPasskey(r) {
		s.jsonError(w, r, http.StatusNotFound, "passkeys.error.none")
		return
	}
	action := r.PostFormValue("action")
	if s.describeChange(r, action) == "" {
		s.jsonError(w, r, http.StatusNotFound, "account.error.approval")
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
// which allows the change once. One that cannot be recorded is not given.
func (s *Server) profileConfirmFinish(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	ce := s.ceremonies.take(ceremonyKey(serverSession(r).ID, "server-confirm", ""))
	if ce == nil || !s.hasPasskey(r) {
		s.jsonError(w, r, http.StatusBadRequest, "methods.error.expired")
		return
	}
	what := s.describeChange(r, ce.approve)
	if what == "" { // the passkey to remove is gone
		s.jsonError(w, r, http.StatusNotFound, "account.error.approval")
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
		s.passkeyRefused(w, r, parsed)
		return
	}
	s.srvLimit.Forgive(clientKey(r))
	if err := s.auditServer(r.Context(), "server.approve", fmt.Sprintf("%s (passkey %q)", what, k.Label)); err != nil {
		s.jsonError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]string{"approval": serverSession(r).Approve(ce.approve)})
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
