package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/session"
)

// Taking out private keys and changing the unlock methods need an approval
// each: the user proves an unlock method for just that action, and the
// token they get allows it once (package approval). An open session is not
// enough, however recent its login. The action names what is approved, and
// with it the item: one approved for a key is no use for another.
const (
	actDump             = "dump"
	actAddPassword      = "methods/password"
	actBackupCode       = "methods/backup-code"
	actBackground       = "methods/background"
	actBackgroundStop   = "methods/background/stop"
	actAddKey           = "methods/key"
	actAddServerPasskey = "methods/server-passkey"

	exportPrefix = "export:"
	methodPrefix = "methods/"
)

// exportAction is taking out the private keys of the items ids.
func exportAction(ids []int64) string {
	ids = slices.Clone(ids)
	slices.Sort(ids)
	var b strings.Builder
	b.WriteString(exportPrefix)
	for i, id := range slices.Compact(ids) {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.FormatInt(id, 10))
	}
	return b.String()
}

// methodAction is changing the unlock method uuid: "rename", "password"
// or "remove".
func methodAction(uuid, what string) string { return methodPrefix + uuid + "/" + what }

// describeAction tells what an action does, for the user who approves it
// and for the audit log, and the one item it is about (0 for none). It
// returns false for an action that does not exist here.
func (s *Server) describeAction(r *http.Request, ds *session.Session, action string) (text string, item int64, ok bool) {
	p := s.printer(r)
	switch action {
	case actDump:
		return p.T("approve.dump"), 0, true
	case actAddPassword:
		return p.T("approve.password_add"), 0, true
	case actBackupCode:
		return p.T("approve.backup_code"), 0, true
	case actBackground:
		return p.T("approve.background"), 0, true
	case actBackgroundStop:
		return p.T("approve.background_stop"), 0, true
	case actAddKey:
		return p.T("approve.key"), 0, true
	case actAddServerPasskey:
		return p.T("approve.server_passkey"), 0, true
	}
	if list, found := strings.CutPrefix(action, exportPrefix); found {
		return s.describeExport(r, ds, list)
	}
	uuid, what, found := strings.Cut(strings.TrimPrefix(action, methodPrefix), "/")
	key := map[string]string{"rename": "approve.rename", "password": "approve.password", "remove": "approve.remove"}[what]
	if !found || key == "" || !strings.HasPrefix(action, methodPrefix) {
		return "", 0, false
	}
	m, err := ds.Handle.Method(r.Context(), uuid)
	if err != nil {
		return "", 0, false
	}
	return p.T(key, m.Label), 0, true
}

func (s *Server) describeExport(r *http.Request, ds *session.Session, list string) (string, int64, bool) {
	snap, err := ds.Handle.Snapshot(r.Context())
	if err != nil {
		return "", 0, false
	}
	names := newIndex(snap).names
	var shown []string
	ids := strings.Split(list, ",")
	var item int64
	for _, v := range ids {
		id, err := strconv.ParseInt(v, 10, 64)
		name, known := names[id]
		if err != nil || !known {
			return "", 0, false
		}
		if len(shown) < 5 {
			shown = append(shown, name)
		}
		item = id
	}
	p := s.printer(r)
	if more := len(ids) - len(shown); more > 0 {
		return p.T("approve.export.more", strings.Join(shown, ", "), more), 0, true
	}
	if len(ids) > 1 {
		item = 0
	}
	return p.T("approve.export", strings.Join(shown, ", ")), item, true
}

// approved uses up the approval that came with the request. Without one
// the user is sent back to give it (the page opens the authentication
// dialog; with JavaScript it is asked before sending).
func (s *Server) approved(w http.ResponseWriter, r *http.Request, action string) bool {
	if dbSession(r).TakeApproval(r.PostFormValue("approval"), action) {
		return true
	}
	s.backWith(w, r, approveQuery(action))
	return false
}

// approvedAt is approved for a form without a dialog of its own: without
// an approval it returns to page, which asks for one.
func (s *Server) approvedAt(w http.ResponseWriter, r *http.Request, action, page string) bool {
	if dbSession(r).TakeApproval(r.PostFormValue("approval"), action) {
		return true
	}
	http.Redirect(w, r, withQuery(page, approveQuery(action)), http.StatusSeeOther)
	return false
}

// approvedToAdd is approved for adding an unlock method or setting a new
// password, which a session opened with the backup code may do without:
// someone who lost every other method has nothing to prove, and would be
// locked out for good.
func (s *Server) approvedToAdd(w http.ResponseWriter, r *http.Request, action string) bool {
	return s.recovering(r, dbSession(r)) || s.approved(w, r, action)
}

// mayAdd is approvedToAdd for a request from a script.
func (s *Server) mayAdd(w http.ResponseWriter, r *http.Request, action string) bool {
	ds := dbSession(r)
	if s.recovering(r, ds) || ds.TakeApproval(r.PostFormValue("approval"), action) {
		return true
	}
	s.jsonError(w, r, http.StatusForbidden, "methods.error.confirm")
	return false
}

// proved finishes a confirmation with the unlock method m: the options may
// be changed for a while, and action, if one was asked for, is approved.
// An approval that cannot be recorded in the audit log is not given.
func (s *Server) proved(r *http.Request, ds *session.Session, m *db.UnlockMethod, action string) (token string, err error) {
	if action != "" {
		text, item, ok := s.describeAction(r, ds, action)
		if !ok {
			return "", errNoAction
		}
		if err := ds.Handle.Audit(context.WithoutCancel(r.Context()), "database.approve", item, fmt.Sprintf("%s (%s %q)", text, m.Type, m.Label)); err != nil {
			return "", err
		}
		token = ds.Approve(action)
	}
	ds.Confirm()
	s.recovered(r, ds)
	return token, nil
}

// confirmsWithKey reports whether the database was opened with a security
// key or passkey that can also confirm: the page then asks for it at once.
func (s *Server) confirmsWithKey(r *http.Request, ds *session.Session) bool {
	if s.webauthn == nil || ds.Method() == "" {
		return false
	}
	m, err := ds.Handle.Method(r.Context(), ds.Method())
	return err == nil && m.WebAuthn() && (!m.ServerPasskey() || s.serverPasskeyExists(m.CredentialID))
}

// errNoAction is an approval asked for something that is not there, such as
// an unlock method removed meanwhile.
var errNoAction = errors.New("no such action")

func approveQuery(action string) string {
	return "reauth=1&approve=" + url.QueryEscape(action)
}

// withQuery adds a query to an address that may have one.
func withQuery(page, query string) string {
	if strings.Contains(page, "?") {
		return page + "&" + query
	}
	return page + "?" + query
}
