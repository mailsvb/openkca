package audit

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite" // registers the "sqlite" driver
)

// ServerFile is the server's own log in the state folder: what happens
// outside any database, such as server logins.
const ServerFile = "audit.db"

// ServerLog names the server's log in exports and syslog messages. No
// database can have this name: it is not a valid file name for one.
const ServerLog = "(server)"

// Sink receives every event after it was written, with the name of its
// log. It must not block.
type Sink func(log string, e Event)

// Server is the server's own log. It has no key, as nothing is unlocked
// while the server runs, so its entries form a chain without seals. A nil
// *Server records nothing.
type Server struct {
	db   *sql.DB
	sink Sink
}

// serverSchema is the user_version of the server's log.
const serverSchema = 1

// OpenServer opens the server's log in the folder dir, creating it at the
// first start.
func OpenServer(ctx context.Context, dir string, sink Sink) (*Server, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, ServerFile)
	// Created here so that the mode is right from the start.
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	f.Close()
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	q.Set("_txlock", "immediate") // read the newest entry and append as one step
	db, err := sql.Open("sqlite", "file:"+(&url.URL{Path: path}).EscapedPath()+"?"+q.Encode())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Server{db: db, sink: sink}
	if err := s.init(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

func (s *Server) init(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var v int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return err
	}
	switch v {
	case serverSchema:
		return nil
	case 0:
	default:
		return fmt.Errorf("version %d is not supported", v)
	}
	for _, stmt := range append(append([]string(nil), DDL...), fmt.Sprintf("PRAGMA user_version = %d", serverSchema)) {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Record appends an event with the actor and client of ctx. It returns
// the entry's ID.
func (s *Server) Record(ctx context.Context, e Event) (int64, error) {
	if s == nil {
		return 0, nil
	}
	e.FromContext(ctx)
	// What happened is recorded even when the client is gone.
	ctx = context.WithoutCancel(ctx)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if err := Append(ctx, tx, &e, nil); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	if s.sink != nil {
		s.sink(ServerLog, e)
	}
	return e.ID, nil
}

// List returns the entries f selects, newest first.
func (s *Server) List(ctx context.Context, f Filter) ([]Event, error) {
	if s == nil {
		return nil, nil
	}
	return List(ctx, s.db, f)
}

// Each calls fn for the entries f selects up to the entry last, oldest
// first.
func (s *Server) Each(ctx context.Context, f Filter, last int64, fn func(Event) error) error {
	if s == nil {
		return nil
	}
	return Each(ctx, s.db, f, last, fn)
}

// Verify checks the log's chain.
func (s *Server) Verify(ctx context.Context) (Report, error) {
	if s == nil {
		return Report{}, nil
	}
	return Verify(ctx, s.db, nil)
}

// Close closes the log.
func (s *Server) Close() error {
	if s == nil {
		return nil
	}
	return s.db.Close()
}
