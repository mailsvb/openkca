package web

import (
	"context"
	"errors"
	"net/http"

	"github.com/mailsvb/openkca/internal/background"
	"github.com/mailsvb/openkca/internal/config"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/vault"
)

// The Background unlock method: OpenKCA generates a secret, adds it as an
// unlock method of type background and writes it to the database's entry
// in the configuration file (databases[].password), then keeps the
// database open with it. Removing the method takes the secret out of the
// file and closes the database in the background: its connectors stop
// and CRLs are no longer signed on their own. A database configured with
// a password by hand keeps that password; stopping the background leaves
// it as an ordinary password.

// backgroundOff returns why the Background method cannot be added to the
// database now (a message key), "" when it can.
func (s *Server) backgroundOff(name string) string {
	switch {
	case s.cfg.Background == nil || s.cfg.ConfigFile == "":
		return "methods.new.background.unavailable"
	case s.cfg.Background.Get(name) != nil:
		return "methods.new.background.on"
	}
	return ""
}

// configuredLabel returns the database's name in the configuration file,
// its store name if it is not listed.
func (s *Server) configuredLabel(name string) string {
	if c, ok := s.store.ConfiguredDB(name); ok {
		return c.Label
	}
	return name
}

// configErrorKey is the message for a configuration file that could not be
// changed.
func configErrorKey(err error) string {
	if errors.Is(err, config.ErrPasswordFile) {
		return "password_file"
	}
	return "config"
}

// addBackground creates the Background method and keeps the database open
// with it.
func (s *Server) addBackground(w http.ResponseWriter, r *http.Request) {
	if !s.approved(w, r, actBackground) {
		return
	}
	ds := dbSession(r)
	s.bgMu.Lock()
	defer s.bgMu.Unlock()
	switch s.backgroundOff(ds.DBName) {
	case "":
	case "methods.new.background.on":
		s.failBack(w, r, "background_on")
		return
	default:
		s.failBack(w, r, "background_unavailable")
		return
	}
	// Not the request's context: once the file is written, the steps
	// after it must run to the end.
	ctx := context.WithoutCancel(r.Context())
	info, err := s.store.Lookup(ctx, ds.DBName)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	label := s.configuredLabel(ds.DBName)
	secret, m, err := ds.Handle.AddBackground(ctx, ds.Keyring())
	if err != nil {
		s.methodError(w, r, err)
		return
	}
	undoMethod := func() {
		if err := ds.Handle.RemoveMethod(ctx, m.UUID); err != nil {
			s.log.Error("removing the background unlock method failed", "db", ds.DBName, "err", err)
		}
	}
	if err := config.SetDatabasePassword(s.cfg.ConfigFile, info.Path, label, secret); err != nil {
		s.log.Error("writing the configuration file failed", "file", s.cfg.ConfigFile, "db", ds.DBName, "err", err)
		undoMethod()
		s.failBack(w, r, configErrorKey(err))
		return
	}
	s.store.SetBackground(ds.DBName, label, true)
	if err := s.cfg.Background.Add(ctx, ds.DBName, []byte(secret)); err != nil {
		s.log.Error("opening the database in the background failed", "db", ds.DBName, "err", err)
		if err := config.SetDatabasePassword(s.cfg.ConfigFile, info.Path, label, ""); err != nil {
			s.log.Error("writing the configuration file failed", "file", s.cfg.ConfigFile, "db", ds.DBName, "err", err)
		}
		s.store.SetBackground(ds.DBName, label, false)
		undoMethod()
		if errors.Is(err, background.ErrOpen) {
			s.failBack(w, r, "background_on")
			return
		}
		s.fail(w, r, err)
		return
	}
	ds.Handle.Audit(ctx, "database.background_on", 0, "kept open in the background, secret in "+s.cfg.ConfigFile) // AddBackground is recorded already
	s.log.Info("database kept open in the background", "db", ds.DBName, "config", s.cfg.ConfigFile, "ip", clientIP(r))
	s.methodsBack(w, r, "notice=background_on")
}

// stopBackground closes the database in the background and takes its
// secret out of the configuration file. A Background method is removed;
// a password set in the file by hand stays an unlock method. A database
// that could not be opened in the background is no longer tried.
func (s *Server) stopBackground(w http.ResponseWriter, r *http.Request) {
	if !s.approved(w, r, actBackgroundStop) {
		return
	}
	ds := dbSession(r)
	s.bgMu.Lock()
	defer s.bgMu.Unlock()
	_, failed := s.cfg.Background.Failure(ds.DBName)
	if s.cfg.Background.Get(ds.DBName) == nil && !failed || s.cfg.ConfigFile == "" {
		s.failBack(w, r, "background_off")
		return
	}
	ctx := context.WithoutCancel(r.Context())
	info, err := s.store.Lookup(ctx, ds.DBName)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var m *db.UnlockMethod
	if id := ds.Handle.ConfiguredMethod(); id != "" {
		if m, err = ds.Handle.Method(ctx, id); err != nil && !errors.Is(err, db.ErrNoMethod) {
			s.fail(w, r, err)
			return
		}
	}
	label := s.configuredLabel(ds.DBName)
	if err := config.SetDatabasePassword(s.cfg.ConfigFile, info.Path, label, ""); err != nil {
		s.log.Error("writing the configuration file failed", "file", s.cfg.ConfigFile, "db", ds.DBName, "err", err)
		s.failBack(w, r, configErrorKey(err))
		return
	}
	open := s.cfg.Background.Remove(ds.DBName)
	s.cfg.Background.Forget(ds.DBName)
	s.store.SetBackground(ds.DBName, label, false)
	s.log.Info("database no longer kept open in the background", "db", ds.DBName, "config", s.cfg.ConfigFile, "ip", clientIP(r))
	if !open {
		ds.Handle.Audit(ctx, "database.background_off", 0, "could not be opened; no longer tried")
		s.methodsBack(w, r, "notice=background_off_failed")
		return
	}
	if m == nil || m.Type != vault.SlotBackground {
		s.methodsBack(w, r, "notice=background_off_password")
		return
	}
	if err := ds.Handle.RemoveMethod(ctx, m.UUID); err != nil {
		s.methodError(w, r, err)
		return
	}
	s.methodsBack(w, r, "notice=background_off")
}
