package web

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/mailsvb/openkca/internal/auth"
)

// User management, for the administrator only (requireAdmin). The
// administrator's own account is not managed here: these handlers refuse it,
// so it can be neither deactivated nor deleted. Only its name changes, by
// changeUsername (account.go), from the same table of users.
//
// Nobody but the user ever knows how they sign in: a new user, and one who
// is reset, sets that up with a one-time link, which the administrator
// passes on. Nothing here opens a database.

// The changes a passkey can approve; the ID of the user follows, except for
// a new one.
const (
	actUserCreate   = "user-create"
	actUserRename   = "user-rename:"
	actUserReset    = "user-reset:"
	actUserPasskeys = "user-passkeys:"
	actUserActivate = "user-activate:"
	actUserDelete   = "user-delete:"
)

// describeUserChange is describeChange for user management.
func (s *Server) describeUserChange(r *http.Request, action string) string {
	p := s.printer(r)
	if action == actUserCreate {
		return p.T("approve.user.create")
	}
	kind, id, _ := strings.Cut(action, ":")
	what := map[string]string{actUserRename: "approve.user.rename", actUserReset: "approve.user.reset", actUserPasskeys: "approve.user.keys",
		actUserActivate: "approve.user.activate", actUserDelete: "approve.user.delete"}[kind+":"]
	u, ok := s.users.ByID(id)
	if what == "" || !ok || u.Admin() {
		return ""
	}
	return p.T(what, u.Username)
}

// userRow is a user as the pages show them.
type userRow struct {
	auth.User
	Status             string // active, disabled, invited or expired
	Passkeys, Sessions int    // Passkeys counts the security keys too
}

func (s *Server) userRow(u auth.User) userRow {
	row := userRow{User: u, Status: "active"}
	switch {
	case u.Disabled:
		row.Status = "disabled"
	case u.Invited():
		row.Status = "invited"
	case u.Logins() == 0:
		row.Status = "expired"
	}
	row.Passkeys = len(u.Keys)
	for _, i := range s.auth.List() {
		if i.User == u.ID {
			row.Sessions++
		}
	}
	return row
}

// userLink is a new one-time link, shown once.
type userLink struct {
	URL   string
	Until time.Time
}

// newUserLink makes the address of a one-time link. The token is in the
// fragment, which browsers send to no server: it gets into no proxy's log.
// app.js posts it.
func newUserLink(r *http.Request, token string, until time.Time) *userLink {
	scheme := "http"
	if isSecure(r) {
		scheme = "https"
	}
	return &userLink{URL: scheme + "://" + r.Host + "/welcome#" + token, Until: until}
}

var userNotices = map[string]bool{"renamed": true, "passkeys": true, "ended": true, "deactivated": true, "activated": true, "deleted": true}

func userNotice(r *http.Request) string {
	if n := r.URL.Query().Get("notice"); userNotices[n] {
		return "users.notice." + n
	}
	return ""
}

// usersPage lists all users; ?dialog=new opens the form for a new one, and
// with ?row= the dialog of that user's row menu.
func (s *Server) usersPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	data := map[string]any{"Dialog": q.Get("dialog")}
	if u, ok := s.users.ByID(q.Get("row")); ok {
		data["Row"] = s.userRow(u)
	}
	s.renderUsers(w, r, http.StatusOK, data, userNotice(r))
}

// userMenu is the row menu of a user in the table, with its dialogs.
func (s *Server) userMenu(w http.ResponseWriter, r *http.Request) {
	u, ok := s.users.ByID(r.PathValue("id"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	s.render(w, r, http.StatusOK, "userrowmenu", &page{Title: "users.title",
		Data: map[string]any{"Row": s.userRow(u), "MaxUsername": auth.MaxUsername}})
}

func (s *Server) renderUsers(w http.ResponseWriter, r *http.Request, status int, data map[string]any, notice string) {
	var rows []userRow
	for _, u := range s.users.List() {
		rows = append(rows, s.userRow(u))
	}
	data["Users"], data["MaxUsername"], data["Confirm"] = rows, auth.MaxUsername, s.confirmDialog(r)
	data["Approval"] = r.URL.Query().Get("approval")
	if s.webauthn != nil {
		data["UserSignal"] = s.userSignal(s.currentUser(r)) // it may be new
	}
	s.render(w, r, status, "users", &page{Title: "users.title", Notice: notice, Data: data})
}

// userCreate adds a manager and shows their one-time link.
func (s *Server) userCreate(w http.ResponseWriter, r *http.Request) {
	typed := strings.TrimSpace(r.PostFormValue("username"))
	refuse := func(status int, key string) {
		s.renderUsers(w, r, status, map[string]any{"Dialog": "new", "DialogError": key, "Username": typed}, "")
	}
	name, ok := auth.ValidUsername(typed)
	switch {
	case !ok:
		refuse(http.StatusUnprocessableEntity, "account.error.username")
		return
	case s.nameTaken(name, ""):
		refuse(http.StatusConflict, "users.error.taken")
		return
	case len(s.users.List()) >= auth.MaxUsers:
		refuse(http.StatusConflict, "users.error.toomany")
		return
	}
	if !s.accountApproved(w, r, actUserCreate, "/users") {
		return
	}
	if err := s.auditServer(r.Context(), "server.user_create", name); err != nil {
		s.fail(w, r, err)
		return
	}
	u, token, err := s.users.Add(name)
	if err != nil {
		s.auditServerFailure(r, "server.user_create", name)
		if errors.Is(err, auth.ErrUsernameTaken) {
			refuse(http.StatusConflict, "users.error.taken")
			return
		}
		s.fail(w, r, err)
		return
	}
	s.log.Info("user created", "username", u.Username, "ip", clientIP(r))
	s.renderUsers(w, r, http.StatusOK, map[string]any{"Row": s.userRow(u), "Link": newUserLink(r, token, u.InviteUntil)}, "")
}

// nameTaken reports whether somebody but the user id has this name.
func (s *Server) nameTaken(name, id string) bool {
	for _, u := range s.users.List() {
		if u.ID != id && strings.EqualFold(u.Username, name) {
			return true
		}
	}
	return false
}

// managedUser returns the user of the request's address. It answers the
// request itself and returns false when there is none, and for the
// administrator.
func (s *Server) managedUser(w http.ResponseWriter, r *http.Request) (auth.User, bool) {
	u, ok := s.users.ByID(r.PathValue("id"))
	switch {
	case !ok:
		s.render(w, r, http.StatusNotFound, "error", &page{Title: "error.title", Error: "users.error.gone"})
		return u, false
	case u.Admin() && r.Method == http.MethodGet:
		http.Redirect(w, r, "/profile", http.StatusSeeOther)
		return u, false
	case u.Admin():
		s.log.Warn("refused: the administrator is not managed as a user", "path", r.URL.Path, "ip", clientIP(r))
		s.render(w, r, http.StatusForbidden, "error", &page{Title: "error.title", Error: "users.error.administrator"})
		return u, false
	}
	return u, true
}

// userPage shows one user; ?dialog=passkeys opens the dialog that removes
// passkeys.
func (s *Server) userPage(w http.ResponseWriter, r *http.Request) {
	if u, ok := s.managedUser(w, r); ok {
		s.renderUser(w, r, http.StatusOK, u.ID, map[string]any{"Dialog": r.URL.Query().Get("dialog")}, userNotice(r))
	}
}

func (s *Server) renderUser(w http.ResponseWriter, r *http.Request, status int, id string, data map[string]any, notice string) {
	u, ok := s.users.ByID(id)
	if !ok {
		http.Redirect(w, r, "/users", http.StatusSeeOther)
		return
	}
	data["User"], data["Managed"] = s.userRow(u), true
	data["Methods"] = s.accountRows(r, u)
	data["Sessions"] = s.sessionRows(r, u.ID)
	data["Confirm"], data["Approval"] = s.confirmDialog(r), r.URL.Query().Get("approval")
	s.render(w, r, status, "user", &page{Title: "users.detail.title", Notice: notice, Data: data})
}

// dlgPasskeys is the only dialog on a user's page; the others belong to the
// row menu in the table of users.
const dlgPasskeys = "passkeys"

// userDialogPage is the page with the dialog of a change to a user.
func userDialogPage(id, dialog string) string {
	if dialog == dlgPasskeys {
		return "/users/" + id
	}
	return "/users?row=" + id
}

// userRefused shows the page of a change that was refused again: its dialog
// is open and says why.
func (s *Server) userRefused(w http.ResponseWriter, r *http.Request, status int, u auth.User, dialog, key string) {
	data := map[string]any{"Dialog": dialog, "DialogError": key}
	if dialog == dlgPasskeys {
		s.renderUser(w, r, status, u.ID, data, "")
		return
	}
	data["Row"] = s.userRow(u)
	s.renderUsers(w, r, status, data, "")
}

// renameRefused is userRefused for a new username, which stays in the form.
func (s *Server) renameRefused(w http.ResponseWriter, r *http.Request, status int, u auth.User, typed, key string) {
	s.renderUsers(w, r, status, map[string]any{"Row": s.userRow(u), "Dialog": "rename", "DialogError": key, "Rename": typed}, "")
}

// userDone goes back to the user's page with a notice, usersDone to the
// table of users.
func userDone(w http.ResponseWriter, r *http.Request, u auth.User, notice string) {
	http.Redirect(w, r, "/users/"+u.ID+"?notice="+notice, http.StatusSeeOther)
}

func usersDone(w http.ResponseWriter, r *http.Request, notice string) {
	http.Redirect(w, r, "/users?notice="+notice, http.StatusSeeOther)
}

// userChange is a confirmed change to a user: action is what the
// confirmation is for, dialog where it is asked. It records event before
// run changes anything, and a failure after it. It returns false when it
// answered the request.
func (s *Server) userChange(w http.ResponseWriter, r *http.Request, u auth.User, action, dialog, event, detail string, run func() error) bool {
	if action != "" && !s.accountApproved(w, r, action+u.ID, userDialogPage(u.ID, dialog)) {
		return false
	}
	if err := s.auditServer(r.Context(), event, detail); err != nil {
		s.fail(w, r, err)
		return false
	}
	if err := run(); err != nil {
		s.auditServerFailure(r, event, detail)
		if errors.Is(err, auth.ErrLastLogin) {
			s.userRefused(w, r, http.StatusConflict, u, dialog, "users.error.lastlogin")
			return false
		}
		s.fail(w, r, err)
		return false
	}
	s.log.Info("user management", "change", event, "detail", detail, "ip", clientIP(r))
	return true
}

// endUser signs a user out everywhere, which closes their databases.
func (s *Server) endUser(id, reason string) int {
	return s.auth.EndWhere(reason, func(ss *auth.ServerSession) bool { return ss.User == id })
}

func (s *Server) userRename(w http.ResponseWriter, r *http.Request) {
	u, ok := s.managedUser(w, r)
	if !ok {
		return
	}
	typed := strings.TrimSpace(r.PostFormValue("username"))
	refuse := func(status int, key string) { s.renameRefused(w, r, status, u, typed, key) }
	name, valid := auth.ValidUsername(typed)
	switch {
	case !valid:
		refuse(http.StatusUnprocessableEntity, "account.error.username")
		return
	case s.nameTaken(name, u.ID):
		refuse(http.StatusConflict, "users.error.taken")
		return
	case name == u.Username:
		usersDone(w, r, "renamed")
		return
	}
	if s.userChange(w, r, u, actUserRename, "rename", "server.user_rename", u.Username+" → "+name,
		func() error { return s.users.SetUsername(u.ID, name) }) {
		usersDone(w, r, "renamed")
	}
}

// userReset takes everything away that the user signs in with, signs them
// out everywhere and shows a new one-time link.
func (s *Server) userReset(w http.ResponseWriter, r *http.Request) {
	u, ok := s.managedUser(w, r)
	if !ok {
		return
	}
	if u.Disabled {
		s.userRefused(w, r, http.StatusConflict, u, "activate", "users.error.disabled")
		return
	}
	var link *userLink
	if s.userChange(w, r, u, actUserReset, "reset", "server.user_reset", u.Username, func() error {
		token, until, err := s.users.Reset(u.ID)
		link = newUserLink(r, token, until)
		return err
	}) {
		s.endUser(u.ID, "sign-in reset")
		u, _ = s.users.ByID(u.ID)
		s.renderUsers(w, r, http.StatusOK, map[string]any{"Row": s.userRow(u), "Link": link}, "")
	}
}

// userPasskeysRemove removes the passkeys and security keys picked in the
// form (field key) and signs out who used them. For the last one the user
// can sign in with there is the reset.
func (s *Server) userPasskeysRemove(w http.ResponseWriter, r *http.Request) {
	u, ok := s.managedUser(w, r)
	if !ok {
		return
	}
	r.ParseForm()
	var labels, ids []string
	for _, k := range u.Keys {
		if slices.Contains(r.PostForm["key"], k.ID) {
			ids, labels = append(ids, k.ID), append(labels, fmt.Sprintf("%q", k.Label))
		}
	}
	if len(ids) == 0 {
		s.userRefused(w, r, http.StatusUnprocessableEntity, u, dlgPasskeys, "users.error.nokey")
		return
	}
	if s.userChange(w, r, u, actUserPasskeys, dlgPasskeys, "server.user_passkeys_remove", u.Username+": "+strings.Join(labels, ", "), func() error {
		removed, err := s.passkeys.Remove(u.ID, ids...)
		for _, k := range removed {
			s.endPasskey(k, "")
		}
		return err
	}) {
		userDone(w, r, u, "passkeys")
	}
}

// userSessionsEnd ends one session (field session) or all of them. Like
// deactivating it needs no confirmation: it may be urgent.
func (s *Server) userSessionsEnd(w http.ResponseWriter, r *http.Request) {
	u, ok := s.managedUser(w, r)
	if !ok {
		return
	}
	id := r.PostFormValue("session")
	detail := u.Username
	if id == "" {
		detail += ": all"
	}
	if s.userChange(w, r, u, "", "", "server.user_sessions_end", detail, func() error {
		s.auth.EndWhere("ended by the administrator", func(ss *auth.ServerSession) bool {
			return ss.User == u.ID && (id == "" || ss.ID == id)
		})
		return nil
	}) {
		userDone(w, r, u, "ended")
	}
}

func (s *Server) userDeactivate(w http.ResponseWriter, r *http.Request) {
	u, ok := s.managedUser(w, r)
	if !ok {
		return
	}
	if s.userChange(w, r, u, "", "", "server.user_deactivate", u.Username, func() error { return s.users.SetDisabled(u.ID, true) }) {
		s.endUser(u.ID, "user deactivated")
		usersDone(w, r, "deactivated")
	}
}

func (s *Server) userActivate(w http.ResponseWriter, r *http.Request) {
	u, ok := s.managedUser(w, r)
	if !ok {
		return
	}
	if s.userChange(w, r, u, actUserActivate, "activate", "server.user_activate", u.Username, func() error { return s.users.SetDisabled(u.ID, false) }) {
		usersDone(w, r, "activated")
	}
}

// userDelete removes a user with their passkeys and sessions.
func (s *Server) userDelete(w http.ResponseWriter, r *http.Request) {
	u, ok := s.managedUser(w, r)
	if !ok {
		return
	}
	if !s.userChange(w, r, u, actUserDelete, "delete", "server.user_delete", u.Username, func() error {
		if err := s.users.Remove(u.ID); err != nil {
			return err
		}
		s.endUser(u.ID, "user deleted")
		return nil
	}) {
		return
	}
	usersDone(w, r, "deleted")
}

// welcomePage is where a one-time link leads: app.js posts the token in
// the address's fragment, without it the user pastes the link's code. The
// address alone uses nothing up, so previews of the link do no harm.
func (s *Server) welcomePage(w http.ResponseWriter, r *http.Request) {
	s.renderWelcome(w, r, http.StatusOK, map[string]any{})
}

func (s *Server) renderWelcome(w http.ResponseWriter, r *http.Request, status int, data map[string]any) {
	data["Insecure"] = !isSecure(r)
	s.render(w, r, status, "welcome", &page{Title: "welcome.title", Data: data})
}

// welcome leads who has a valid token to the page that sets up how they
// sign in, in a session that reaches nothing else (accountrestore.go). The
// link is used up only once that is done. In a browser where somebody is
// signed in it asks first, since that login ends.
func (s *Server) welcome(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxLoginForm)
	token := strings.TrimSpace(r.PostFormValue("token"))
	if _, t, ok := strings.Cut(token, "#"); ok { // the whole link was pasted
		token = t
	}
	u, ok := s.users.ByInvite(token)
	if !ok {
		s.log.Warn("one-time link refused: unknown, used or expired", "ip", clientIP(r))
		s.renderWelcome(w, r, http.StatusForbidden, map[string]any{"Error": "welcome.error.link"})
		return
	}
	if ss := s.session(r, true); ss != nil && !(ss.Invite == u.InviteHash) && !r.PostForm.Has("go") {
		s.renderWelcome(w, r, http.StatusOK, map[string]any{"Token": token, "Username": u.Username, "Current": s.nameOf(ss)})
		return
	}
	l := auth.Login{User: u.ID, Name: u.Username, Method: "one-time link", Invite: u.InviteHash}
	if s.startSession(w, r, l, l.Method) == nil {
		s.renderWelcome(w, r, http.StatusInternalServerError, map[string]any{"Error": "login.error.audit"})
		return
	}
	http.Redirect(w, r, profileBase+"/restore", http.StatusSeeOther)
}

func (s *Server) nameOf(ss *auth.ServerSession) string {
	u, _ := s.users.ByID(ss.User)
	return u.Username
}
