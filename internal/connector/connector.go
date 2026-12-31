// Package connector finds the connectors that the databases open in the
// background offer to clients. Every protocol's server uses it: a connector
// is addressed by its type and label, whichever database it is in.
package connector

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/mailsvb/openkca/internal/background"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/store"
)

// Reasons a connector cannot serve requests, besides those of
// store.CAProblem.
const (
	Unsupported   = "unsupported"    // a connector of another type
	Disabled      = "disabled"       // switched off
	NotBackground = "not_background" // its database is not open in the background
	LabelConflict = "label_conflict" // another database has the label too
	BadConfig     = "config"         // its settings are unusable
)

// Lookup errors.
var (
	ErrNotFound    = errors.New("there is no such connector")
	ErrUnavailable = errors.New("the connector is not available")
)

// Finder finds the connectors of one type.
type Finder struct {
	Background *background.Holder
	Type       string                   // db.ConnectorEST, ...
	Valid      func(config string) bool // reports whether stored settings are usable
	Now        func() time.Time
	Log        *slog.Logger
}

// Target is a connector together with the background database it is in.
type Target struct {
	DB   *background.Database
	Snap *db.Snapshot
	C    *db.Connector
}

// CA returns the connector's CA certificate item, nil for an ACME
// connector, whose profiles have theirs.
func (t *Target) CA() *db.Cert {
	for _, c := range t.Snap.Certs {
		if c.ID == t.C.CAID {
			return c
		}
	}
	return nil
}

func (f *Finder) targets(ctx context.Context, label string) []*Target {
	var out []*Target
	for _, d := range f.Background.Databases() {
		snap, err := d.Handle.Snapshot(ctx)
		if err != nil {
			continue
		}
		if c := snap.ConnectorByLabel(f.Type, label); c != nil {
			out = append(out, &Target{DB: d, Snap: snap, C: c})
		}
	}
	return out
}

// Owners returns the background databases (store names) with a connector
// of this type labelled label.
func (f *Finder) Owners(ctx context.Context, label string) []string {
	var out []string
	for _, t := range f.targets(ctx, label) {
		out = append(out, t.DB.Name)
	}
	return out
}

// Served reports whether the database is open in the background, so that
// its connectors can be served.
func (f *Finder) Served(name string) bool { return f.Background.Get(name) != nil }

// Problem reports why a connector of a database cannot serve requests: ""
// when it can, else a reason code (store.ConnCA* or one of the constants
// above).
func (f *Finder) Problem(ctx context.Context, dbName string, snap *db.Snapshot, c *db.Connector) string {
	switch {
	case c.Type != f.Type:
		return Unsupported
	case !c.Enabled:
		return Disabled
	case !f.Served(dbName):
		return NotBackground
	case len(f.Owners(ctx, c.Label)) > 1:
		return LabelConflict
	}
	if p := store.ConnectorCAProblem(snap, c, f.Now()); p != "" {
		return p
	}
	if !f.Valid(c.Config) {
		return BadConfig
	}
	return ""
}

// Lookup finds the connector labelled label and checks that it can serve.
// The error is ErrNotFound or ErrUnavailable; the log says why.
func (f *Finder) Lookup(ctx context.Context, label string) (*Target, error) {
	found := f.targets(ctx, label)
	switch {
	case len(found) == 0:
		return nil, ErrNotFound
	case len(found) > 1:
		f.Log.Warn("connector label used by more than one database, not served", "type", f.Type, "label", label)
		return nil, ErrUnavailable
	}
	t := found[0]
	if p := f.Problem(ctx, t.DB.Name, t.Snap, t.C); p != "" {
		f.Log.Warn("connector not available", "type", f.Type, "db", t.DB.Name, "label", label, "reason", p)
		return nil, ErrUnavailable
	}
	return t, nil
}
