package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/session"
	"github.com/mailsvb/openkca/internal/store"
	"github.com/mailsvb/openkca/internal/vault"
)

// A login with the backup code is for getting back into a database, and for
// nothing else: its session (session.Restoring) reaches only the page that
// sets up a new unlock method (requireDB holds it there). That replaces
// every other method and the used code at once (store.RestoreAccess), after
// which the session is one like any other. Until then nothing has changed
// and the code stays valid.

// restoreKinds are the kinds of unlock method that restore the access, the
// first one offered open.
var restoreKinds = []string{"password", "passkey", "security-key"}

// restoreErrors are the errors the page may show.
var restoreErrors = map[string]bool{"mismatch": true, "short": true, "label": true}

// restoreAt answers whatever a session asks for that has to restore its
// access first, at target. first is the message for scripts.
func (s *Server) restoreAt(w http.ResponseWriter, r *http.Request, target, first string) {
	switch {
	case isHTMX(r):
		w.Header().Set("HX-Redirect", target)
		w.WriteHeader(http.StatusForbidden)
	case wantsJSON(r), r.Header.Get("X-CSRF-Token") != "":
		s.jsonError(w, r, http.StatusForbidden, first)
	default:
		http.Redirect(w, r, target, http.StatusSeeOther)
	}
}

// keptByRestore says which unlock methods restoring the access leaves
// alone: the one that keeps the database open in the background, also while
// OpenKCA is still trying to open it. A Background secret logs nobody in;
// one no longer in the configuration file goes too.
func (s *Server) keptByRestore(ds *session.Session) func(m *db.UnlockMethod) bool {
	configured := ds.Handle.ConfiguredMethod()
	_, trying := s.cfg.Background.Failure(ds.DBName)
	return func(m *db.UnlockMethod) bool {
		return m.UUID == configured || trying && m.Type == vault.SlotBackground
	}
}

func (s *Server) restorePage(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	ms, err := ds.Handle.Methods(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	keep := s.keptByRestore(ds)
	var removed, kept []db.UnlockMethod
	for _, t := range vault.SlotTypes {
		for _, m := range ms {
			switch {
			case m.Type != t || t == vault.SlotBackupCode:
			case keep(&m):
				kept = append(kept, m)
			default:
				removed = append(removed, m)
			}
		}
	}
	data := map[string]any{"Base": "/db/" + ds.DBName, "Texts": "restore", "Name": s.header(r, ds).Label, "Removed": removed, "Kept": kept, "Kinds": s.methodKinds(restoreKinds), "WebAuthn": s.webauthn != nil,
		"MinLen": store.MinPasswordLen, "MaxLabel": store.MaxLabelLength}
	if e := r.URL.Query().Get("error"); restoreErrors[e] {
		data["Error"] = "methods.error." + e
	}
	s.render(w, r, http.StatusOK, "restore", &page{Title: "restore.title", Data: data})
}

// restoreWithPassword restores the access with a new password.
func (s *Server) restoreWithPassword(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	back := func(key string) {
		http.Redirect(w, r, dbPath(ds.DBName)+"restore?error="+key, http.StatusSeeOther)
	}
	pw, bad := newPassword(r)
	if bad != "" {
		back(bad)
		return
	}
	defer clear(pw)
	m := db.UnlockMethod{Type: vault.SlotPassword, Label: r.PostFormValue("label")}
	switch err := s.restore(r, ds, ds.Recovery(), m, pw); {
	case err == nil:
		http.Redirect(w, r, dbPath(ds.DBName)+"restore/done", http.StatusSeeOther)
	case errors.Is(err, store.ErrShortPassword):
		back("short")
	case errors.Is(err, store.ErrBadLabel):
		back("label")
	case errors.Is(err, store.ErrBackupCodeGone) && ds.Ready(): // the form was sent twice at once
		http.Redirect(w, r, dbPath(ds.DBName)+"restore/done", http.StatusSeeOther)
	case errors.Is(err, store.ErrBackupCodeGone):
		http.Redirect(w, r, "/?db="+url.QueryEscape(ds.DBName)+"&error=dblogin.error.codegone", http.StatusSeeOther)
	default:
		s.fail(w, r, err)
	}
}

// restoreWithKey restores the access with a new security key or passkey,
// whose registration has just been verified (storeKey).
func (s *Server) restoreWithKey(w http.ResponseWriter, r *http.Request, ds *session.Session, code string, m db.UnlockMethod, prf []byte) {
	switch err := s.restore(r, ds, code, m, prf); {
	case err == nil:
		s.writeJSON(w, http.StatusOK, map[string]string{"redirect": dbPath(ds.DBName) + "restore/done"})
	case errors.Is(err, store.ErrBadLabel):
		s.jsonError(w, r, http.StatusUnprocessableEntity, "methods.error.label")
	case errors.Is(err, store.ErrBackupCodeGone):
		s.jsonError(w, r, http.StatusConflict, "dblogin.error.codegone")
	default:
		s.log.Error("restoring the access failed: nothing was changed", "db", ds.DBName, "err", err)
		s.jsonError(w, r, http.StatusInternalServerError, "restore.error.failed")
	}
}

// restore makes m, opened by secret, the database's new unlock method in
// place of the others, closes the database everywhere else and turns the
// session into an ordinary one. When the code is gone, the session ends.
func (s *Server) restore(r *http.Request, ds *session.Session, code string, m db.UnlockMethod, secret []byte) error {
	// The background method must not change meanwhile.
	s.bgMu.Lock()
	defer s.bgMu.Unlock()
	// Once it is stored, the steps after it must run to the end.
	res, err := ds.Handle.RestoreAccess(context.WithoutCancel(r.Context()), ds.Keyring(), code, m, secret, s.keptByRestore(ds))
	if errors.Is(err, store.ErrBackupCodeGone) && ds.Restoring() {
		s.dbs.End(ds.ID, "backup code gone")
	}
	if err != nil {
		return err
	}
	s.dbs.EndDatabase(ds.DBName, ds.ID, "access restored with the backup code")
	ds.SetOnce(res)
	ds.Restored(res.Method.UUID, res.Method.CredentialID)
	ds.Confirm()
	s.log.Info("access restored with the backup code: other unlock methods removed", "db", ds.DBName, "type", res.Method.Type,
		"removed", len(res.Removed), "kept", len(res.Kept), "ip", clientIP(r))
	return nil
}

// restoredPage tells what restoring the access did and shows the new backup
// code, once: later it leads to the unlock methods.
func (s *Server) restoredPage(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	var res *store.Restored
	if r.Method == http.MethodGet { // HEAD shows nothing
		res, _ = ds.TakeOnce().(*store.Restored)
	}
	if res == nil {
		http.Redirect(w, r, dbPath(ds.DBName)+"methods", http.StatusSeeOther)
		return
	}
	data := map[string]any{"Base": "/db/" + ds.DBName, "Texts": "restore.done", "Next": dbPath(ds.DBName), "MethodsPage": dbPath(ds.DBName) + "methods",
		"CodeFile": ds.DBName + "-backup-code.txt", "Restored": res, "NewCode": res.Code}
	// The password manager forgets the passkeys removed.
	if ms, err := ds.Handle.Methods(r.Context()); err == nil {
		data["Signal"], _ = s.methodsSignal(r, ds.Handle, ms)
	}
	s.render(w, r, http.StatusOK, "restored", &page{Title: "restore.done.title", Data: data})
}
