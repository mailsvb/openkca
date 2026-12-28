// Package background keeps the databases configured with a password open
// for as long as OpenKCA runs, with their keyring unlocked, so that OpenKCA can
// do CA work (such as signing revocation lists) without anyone logged in.
//
// Web sessions on the same database share its open handle (store.Acquire
// counts references) but each unlocks its own keyring with the password
// the user enters; the background keyring is never handed to a session.
package background

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/store"
	"github.com/mailsvb/openkca/internal/vault"
)

// Database is one database held open in the background.
type Database struct {
	Name   string // the store name (file name without .okca)
	Label  string // the configured name
	Handle *store.Handle

	mu sync.Mutex
	kr *vault.Keyring

	stop context.CancelFunc // ends its work; nil while not running (Holder.mu)
	done chan struct{}      // closed when its work ended
}

// Keyring returns the database's keyring, nil once Holder.Close wiped it.
// Callers must not keep it beyond the job at hand.
func (d *Database) Keyring() *vault.Keyring {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.kr
}

// Holder holds the background databases. Databases can be added and
// removed while it runs (the web UI's Background unlock method).
type Holder struct {
	st    *store.Store
	mu    sync.Mutex
	dbs   []*Database
	byKey map[string]*Database
	ctx   context.Context // Run's, nil before Run and after it returned
	wg    sync.WaitGroup  // the running databases' work
}

// Open opens and unlocks every configured database that has a password
// or background secret, in the order of the configuration. passwords maps
// store names to those secrets. If any database fails to open (missing,
// locked by another process, wrong password), the ones opened so far are
// closed again and the error says which one failed.
func Open(ctx context.Context, st *store.Store, names []string, passwords map[string][]byte) (*Holder, error) {
	h := &Holder{st: st, byKey: map[string]*Database{}}
	for _, name := range names {
		pw, ok := passwords[name]
		if !ok || len(pw) == 0 {
			continue
		}
		if err := h.Add(ctx, name, pw); err != nil {
			h.Close()
			return nil, err
		}
	}
	return h, nil
}

// ErrOpen is returned by Add for a database that is open in the background
// already.
var ErrOpen = errors.New("the database is open in the background already")

// Add opens and unlocks one database with the configuration file's
// password or background secret and, while Run runs, starts its work.
func (h *Holder) Add(ctx context.Context, name string, secret []byte) error {
	if h == nil {
		return errors.New("databases cannot be kept open in the background here")
	}
	label := name
	if c, ok := h.st.ConfiguredDB(name); ok {
		label = c.Label
	}
	h.mu.Lock()
	_, dup := h.byKey[name]
	h.mu.Unlock()
	if dup {
		return ErrOpen
	}
	d, err := open(ctx, h.st, name, label, secret)
	if err != nil {
		return fmt.Errorf("database %q (%s): %w", label, name, err)
	}
	h.mu.Lock()
	if _, dup := h.byKey[name]; dup {
		h.mu.Unlock()
		d.close()
		return ErrOpen
	}
	h.dbs = append(h.dbs, d)
	h.byKey[name] = d
	if h.ctx != nil {
		h.start(d)
	}
	h.mu.Unlock()
	slog.Info("database open in the background", "db", name, "name", label)
	return nil
}

// Remove ends the background work of a database, wipes its keyring and
// releases it; its connectors stop serving. It reports whether the
// database was open in the background.
func (h *Holder) Remove(name string) bool {
	if h == nil {
		return false
	}
	h.mu.Lock()
	d, ok := h.byKey[name]
	if ok {
		delete(h.byKey, name)
		h.dbs = slices.DeleteFunc(h.dbs, func(x *Database) bool { return x == d })
	}
	stop, done := d.stopFuncs()
	h.mu.Unlock()
	if !ok {
		return false
	}
	if stop != nil {
		stop()
		<-done
	}
	d.Handle.Audit(context.Background(), "database.background_off", 0, "no longer kept open in the background")
	d.close()
	slog.Info("database no longer open in the background", "db", name, "name", d.Label)
	return true
}

func (d *Database) stopFuncs() (context.CancelFunc, chan struct{}) {
	if d == nil {
		return nil, nil
	}
	return d.stop, d.done
}

func open(ctx context.Context, st *store.Store, name, label string, secret []byte) (*Database, error) {
	hd, err := st.Acquire(ctx, name)
	if err != nil {
		return nil, err
	}
	kr, m, err := hd.UnlockConfigured(ctx, secret)
	if err != nil {
		if errors.Is(err, pki.ErrWrongPassword) {
			hd.AuditFailure(ctx, "database.unlock_failed", 0, "background")
			err = errors.New("the configured password is wrong")
		}
		hd.Release()
		return nil, err
	}
	// That slot must keep working while the database is open in the
	// background.
	hd.SetConfiguredMethod(m.UUID)
	if err := hd.Audit(ctx, "database.unlock", 0, fmt.Sprintf("background, %s %q", m.Type, m.Label)); err != nil {
		hd.SetConfiguredMethod("")
		kr.Wipe()
		hd.Release()
		return nil, fmt.Errorf("writing the audit log: %w", err)
	}
	return &Database{Name: name, Label: label, Handle: hd, kr: kr}, nil
}

// close wipes the keyring and releases the database.
func (d *Database) close() {
	d.mu.Lock()
	if d.kr != nil {
		d.kr.Wipe()
		d.kr = nil
	}
	d.mu.Unlock()
	d.Handle.SetConfiguredMethod("")
	d.Handle.Release()
}

// Get returns the background database with this store name, nil if there
// is none.
func (h *Holder) Get(name string) *Database {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.byKey[name]
}

// Databases returns the background databases in configuration order.
func (h *Holder) Databases() []*Database {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]*Database(nil), h.dbs...)
}

// TickInterval is how often the background work runs without a change:
// it catches CRLs whose half validity passed and entries that aged out.
var TickInterval = time.Minute

// Run does the background CA work of every database, including those
// added later, until ctx ends: after each change to a database and every
// TickInterval, it signs the CRLs that are due (store.Handle.SignDueCRLs).
// It returns when ctx ends and that work stopped.
func (h *Holder) Run(ctx context.Context) {
	h.mu.Lock()
	h.ctx = ctx
	for _, d := range h.dbs {
		h.start(d)
	}
	h.mu.Unlock()
	<-ctx.Done()
	h.mu.Lock()
	h.ctx = nil
	h.mu.Unlock()
	h.wg.Wait()
}

// start runs a database's work under h.ctx; h.mu is held.
func (h *Holder) start(d *Database) {
	ctx, stop := context.WithCancel(h.ctx)
	d.stop, d.done = stop, make(chan struct{})
	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		defer close(d.done)
		d.run(ctx)
	}()
}

func (d *Database) run(ctx context.Context) {
	changed := d.Handle.Watch()
	defer d.Handle.Unwatch(changed)
	t := time.NewTicker(TickInterval)
	defer t.Stop()
	for {
		if kr := d.Keyring(); kr != nil {
			if _, err := d.Handle.SignDueCRLs(ctx, kr, time.Now()); err != nil && ctx.Err() == nil {
				slog.Error("background CRL check failed", "db", d.Name, "err", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-changed:
		case <-t.C:
		}
	}
}

// Close wipes every keyring and releases the databases. Run must have
// returned.
func (h *Holder) Close() {
	if h == nil {
		return
	}
	h.mu.Lock()
	dbs := h.dbs
	h.dbs, h.byKey = nil, map[string]*Database{}
	h.mu.Unlock()
	for _, d := range dbs {
		d.close()
	}
}
