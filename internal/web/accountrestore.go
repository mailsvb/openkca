package web

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/mailsvb/openkca/internal/auth"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/vault"
)

// Restoring an account works as restoring a database does (restore.go), and
// apart from it: neither touches the other. A login with the account's
// backup code, or with the one-time link of a new or reset user, starts a
// session that reaches nothing but the page that sets up a new way to sign
// in (requireServer holds it there). That replaces every other one in one
// step (auth.UserStore Restore and Redeem). Then all the user's sessions
// end, this one too, and an ordinary one begins.

// requireServer is what everything behind the login goes through: a session
// that has to restore its account first is held at that page.
func (s *Server) requireServer(next http.HandlerFunc) http.HandlerFunc {
	return s.requireLogin(func(w http.ResponseWriter, r *http.Request) {
		if serverSession(r).Restoring() {
			s.restoreAt(w, r, profileBase+"/restore", "restore.account.first")
			return
		}
		next(w, r)
	})
}

// requireAccountRestore is for the page that restores the account, and only
// for sessions that have to.
func (s *Server) requireAccountRestore(next http.HandlerFunc) http.HandlerFunc {
	return s.requireLogin(func(w http.ResponseWriter, r *http.Request) {
		if !serverSession(r).Restoring() {
			http.Redirect(w, r, profileBase, http.StatusSeeOther)
			return
		}
		next(w, r)
	})
}

// loginWithCode signs a user in with the backup code of their account.
func (s *Server) loginWithCode(r *http.Request, username string) (l auth.Login, key string, status int) {
	reason := ""
	var u auth.User
	key, status = s.limitedCheck(r, "login.error.code", func() bool {
		var nameOK, codeOK bool
		u, nameOK, codeOK = s.users.CheckBackupCode(username, r.PostFormValue("code"))
		switch {
		case !nameOK:
			reason = "unknown username"
		case !codeOK:
			reason = "wrong backup code for " + u.Username
		case u.Disabled:
			reason = u.Username + " is deactivated"
		}
		return codeOK
	})
	if key == "" && u.Disabled {
		key, status = "login.error.disabled", http.StatusForbidden
	}
	if reason != "" {
		s.log.Warn("server login failed", "reason", reason, "ip", clientIP(r))
		s.auditServerFailure(r, "server.login_failed", "backup code: "+reason)
	}
	if key != "" {
		return l, key, status
	}
	return auth.Login{User: u.ID, Name: u.Username, Method: "backup code", Recovery: u.BackupCode.ID}, "", http.StatusOK
}

// accountRestorePage tells what restoring the account does and offers the
// new ways to sign in.
func (s *Server) accountRestorePage(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	data := map[string]any{"Base": profileBase, "Texts": "restore.account", "Name": u.Username, "Kinds": restoreKinds,
		"WebAuthn": s.webauthn != nil, "MinLen": auth.MinPassword, "MaxLabel": auth.MaxPasskeyLabel, "Username": u.Username}
	if serverSession(r).Invite != "" {
		data["Texts"], data["Invite"], data["Removed"] = "restore.invite", true, []db.UnlockMethod{}
	} else {
		data["Removed"] = withoutCode(sortedMethods(s.accountMethods(r, u)))
	}
	if e := r.URL.Query().Get("error"); restoreErrors[e] {
		data["Error"] = "methods.error." + e
	}
	title := "restore.title"
	if data["Invite"] != nil {
		title = "restore.invite.title"
	}
	s.render(w, r, http.StatusOK, "restore", &page{Title: title, Data: data})
}

func withoutCode(ms []db.UnlockMethod) (out []db.UnlockMethod) {
	for _, m := range ms {
		if m.Type != vault.SlotBackupCode {
			out = append(out, m)
		}
	}
	return out
}

// accountRestoreWithPassword restores the account with a new password.
func (s *Server) accountRestoreWithPassword(w http.ResponseWriter, r *http.Request) {
	pw, bad := newAccountPassword(r)
	if bad != "" {
		http.Redirect(w, r, profileBase+"/restore?error="+bad, http.StatusSeeOther)
		return
	}
	defer clear(pw)
	select {
	case s.loginSlots <- struct{}{}:
	case <-r.Context().Done():
		return
	}
	hash := auth.HashPassword(pw)
	<-s.loginSlots
	target, key, err := s.restoreAccount(w, r, auth.NewLogin{PasswordHash: hash})
	switch {
	case key != "":
		p := s.loginForm(r, "")
		p.Error = key
		s.render(w, r.WithContext(withoutSession(r.Context())), http.StatusForbidden, "login", p)
	case err != nil:
		s.fail(w, r, err)
	default:
		http.Redirect(w, r, target, http.StatusSeeOther)
	}
}

// accountRestoreWithKey restores the account with a new passkey or security
// key, whose registration has just been verified.
func (s *Server) accountRestoreWithKey(w http.ResponseWriter, r *http.Request, k auth.Passkey) {
	target, key, err := s.restoreAccount(w, r, auth.NewLogin{Key: &k})
	switch {
	case key != "":
		s.jsonError(w, r, http.StatusConflict, key)
	case errors.Is(err, auth.ErrPasskeyLabel):
		s.jsonError(w, r, http.StatusUnprocessableEntity, "methods.error.label")
	case err != nil:
		s.log.Error("restoring an account failed: nothing was changed", "err", err)
		s.jsonError(w, r, http.StatusInternalServerError, "restore.account.error.failed")
	default:
		s.writeJSON(w, http.StatusOK, map[string]string{"redirect": target})
	}
}

// accountRestored is what restoring an account did, for the page after it.
type accountRestored struct {
	Method  db.UnlockMethod
	Removed []db.UnlockMethod
	Code    string
}

// restoreAccount makes m what the user signs in with from now on, ends all
// their sessions and starts an ordinary one. It returns the page to go on
// with. When the backup code or link is no longer valid, nothing changes,
// the session ends and key is the message for the user.
func (s *Server) restoreAccount(w http.ResponseWriter, r *http.Request, m auth.NewLogin) (target, key string, err error) {
	ss, u := serverSession(r), s.currentUser(r)
	how := "password"
	if m.Key != nil {
		how = keyText(m.Key)
	}
	event, reason := "server.restore", "account restored with the backup code"
	detail := "new " + how + "; every other sign-in method removed"
	if ss.Invite != "" {
		event, reason, detail = "server.user_setup", "one-time link used", u.Username+": "+how
	}
	if err := s.auditServer(r.Context(), event, detail); err != nil {
		return "", "", err
	}
	var after auth.User
	res := &accountRestored{}
	if ss.Invite != "" {
		after, err = s.users.Redeem(u.ID, ss.Invite, m)
	} else {
		var before auth.User
		before, after, res.Code, err = s.users.Restore(u.ID, ss.Recovery, m)
		res.Removed = withoutCode(sortedMethods(s.accountMethods(r, before)))
	}
	if err != nil {
		s.auditServerFailure(r, event, detail)
		switch {
		case errors.Is(err, auth.ErrBackupCode):
			key = "login.error.codegone"
		case errors.Is(err, auth.ErrInvite), errors.Is(err, auth.ErrNoUser):
			key = "welcome.error.link"
		default:
			return "", "", err
		}
		s.auth.EndWhere("no longer valid", func(o *auth.ServerSession) bool { return o.ID == ss.ID })
		return "", key, nil
	}
	s.endUser(u.ID, reason)
	s.log.Info(reason, "username", after.Username, "with", how, "ip", clientIP(r))
	var k *auth.Passkey
	method := "password"
	if len(after.Keys) == 1 {
		k = &after.Keys[0]
		method = strings.ReplaceAll(k.Type, "_", " ")
	}
	next := s.startServerSession(w, r, after, method, k)
	if next == nil {
		return "/login", "", nil
	}
	if ss.Invite != "" {
		if k == nil {
			next.OfferUpgrade(upgradeWindow)
		}
		return "/", "", nil
	}
	res.Method = withoutCode(s.accountMethods(r, after))[0]
	next.SetOnce(res)
	return profileBase + "/restore/done", "", nil
}

// accountRestoredPage tells what restoring the account did and shows the
// new backup code, once: later it leads to the profile.
func (s *Server) accountRestoredPage(w http.ResponseWriter, r *http.Request) {
	var res *accountRestored
	if r.Method == http.MethodGet { // HEAD shows nothing
		res, _ = serverSession(r).TakeOnce().(*accountRestored)
	}
	if res == nil {
		http.Redirect(w, r, profileBase, http.StatusSeeOther)
		return
	}
	u := s.currentUser(r)
	data := map[string]any{"Base": profileBase, "Texts": "restore.account.done", "Next": "/", "MethodsPage": profileBase + "#methods",
		"CodeFile": fmt.Sprintf("openkca-%s-backup-code.txt", u.Username), "Restored": res, "NewCode": res.Code}
	if s.webauthn != nil {
		data["Signal"] = signalJSON(s.serverSignal(u))
	}
	s.render(w, r, http.StatusOK, "restored", &page{Title: "restore.done.title", Data: data})
}
