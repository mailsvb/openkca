// Package background keeps the databases configured with a password open
// for as long as OpenKCA runs, with their keyring unlocked, so that OpenKCA can
// do CA work (such as signing revocation lists) without anyone logged in.
//
// Web sessions on the same database share its open handle (store.Acquire
// counts references) but each unlocks its own keyring with the password
// the user enters; the background keyring is never handed to a session.
//
// A database that cannot be opened (its file is missing, locked by another
// process, or its secret is wrong) does not keep the others from being
// served: it is tried again until it opens, and Failures says why it does
// not.
package background

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"slices"
	"sync"
	"sync/atomic"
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

	ocsp atomic.Pointer[store.OCSPIndex] // nil until it was made first

	signed uint64 // the snapshot's Gen when sign last ran (only sign uses it)

	statusMu sync.Mutex
	status   map[string]Status // by job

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

// Status is how a database's background work went last.
type Status struct {
	LastRun time.Time
	Err     string    // what went wrong, "" for nothing
	Since   time.Time // when it began to go wrong
}

// The background jobs of a database.
const (
	jobSign = "sign" // CRLs and OCSP responder certificates
	jobOCSP = "ocsp" // what answers OCSP requests
)

// Status returns how the background work went last: the newest run and, if
// any job failed, the oldest failure that lasts.
func (d *Database) Status() Status {
	d.statusMu.Lock()
	defer d.statusMu.Unlock()
	var out Status
	for _, s := range d.status {
		if s.LastRun.After(out.LastRun) {
			out.LastRun = s.LastRun
		}
		if s.Err != "" && (out.Err == "" || s.Since.Before(out.Since)) {
			out.Err, out.Since = s.Err, s.Since
		}
	}
	return out
}

func (d *Database) ran(job string, err error) {
	d.statusMu.Lock()
	defer d.statusMu.Unlock()
	if d.status == nil {
		d.status = map[string]Status{}
	}
	s := Status{LastRun: time.Now()}
	if err != nil {
		s.Err, s.Since = err.Error(), s.LastRun
		if old := d.status[job]; old.Err != "" {
			s.Since = old.Since
		}
	}
	d.status[job] = s
}

// OCSP returns what answers OCSP requests for the database's CAs, nil when
// that is not known yet or the database is closed. It follows every change
// to the database within moments.
func (d *Database) OCSP() *store.OCSPIndex { return d.ocsp.Load() }

// Holder holds the background databases. Databases can be added and
// removed while it runs (the web UI's Background unlock method).
type Holder struct {
	st      *store.Store
	secret  SecretFunc
	opening sync.Mutex // opening a database, one at a time; taken before mu
	mu      sync.Mutex
	dbs     []*Database
	byKey   map[string]*Database
	failed  []*Failure      // the databases to try again, in configuration order
	ctx     context.Context // Run's, nil before Run and after it returned
	wg      sync.WaitGroup  // the running databases' work
}

// SecretFunc returns the password or background secret the configuration
// file has for a database now, nil when it has none: then the database is
// not kept open. The holder wipes what it returns.
type SecretFunc func(name string) ([]byte, error)

// Secrets returns a SecretFunc for fixed secrets by store name.
func Secrets(m map[string][]byte) SecretFunc {
	return func(name string) ([]byte, error) { return bytes.Clone(m[name]), nil }
}

// Failure is a database that should be open in the background but could
// not be opened. Run tries it again.
type Failure struct {
	Name  string // the store name
	Label string // the configured name
	Err   error  // why the last try failed
	Since time.Time
	Next  time.Time // when it is tried again

	wait time.Duration // before the next try
}

// How long the holder waits before it tries a database again: RetryMin,
// then twice as long each time up to RetryMax.
var (
	RetryMin = 5 * time.Second
	RetryMax = 5 * time.Minute
)

// Open opens and unlocks every configured database that secret has a
// password or background secret for, in the order of the configuration. One
// that fails to open is logged and tried again by Run. The error is that of
// ctx: the databases opened so far are closed again.
func Open(ctx context.Context, st *store.Store, names []string, secret SecretFunc) (*Holder, error) {
	h := &Holder{st: st, secret: secret, byKey: map[string]*Database{}}
	for _, name := range names {
		wanted, err := h.try(ctx, name, false)
		if cerr := ctx.Err(); cerr != nil {
			h.Close()
			return nil, cerr
		}
		if !wanted || err == nil {
			continue
		}
		now := time.Now()
		f := &Failure{Name: name, Label: h.label(name), Err: err, Since: now, Next: now.Add(RetryMin), wait: RetryMin}
		h.failed = append(h.failed, f)
		slog.Error("a database cannot be kept open in the background; trying again", "db", name, "name", f.Label, "err", err)
	}
	return h, nil
}

// try opens a database with its secret from the configuration; wanted is
// false when it has none (any more). quiet leaves a wrong secret out of the
// database's audit log, which has it from the try before.
func (h *Holder) try(ctx context.Context, name string, quiet bool) (wanted bool, err error) {
	if h.secret == nil {
		return false, nil
	}
	defer func() {
		if p := recover(); p != nil {
			slog.Error("opening a database in the background panicked", "db", name, "panic", p, "stack", string(debug.Stack()))
			wanted, err = true, fmt.Errorf("internal error: %v", p)
		}
	}()
	secret, err := h.secret(name)
	if err != nil {
		return true, fmt.Errorf("reading its secret: %w", err)
	}
	if len(secret) == 0 {
		return false, nil
	}
	defer clear(secret)
	return true, h.add(ctx, name, secret, quiet)
}

func (h *Holder) label(name string) string {
	if c, ok := h.st.ConfiguredDB(name); ok {
		return c.Label
	}
	return name
}

// Failures returns the databases that should be open in the background but
// could not be opened.
func (h *Holder) Failures() []Failure {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]Failure, len(h.failed))
	for i, f := range h.failed {
		out[i] = *f
	}
	return out
}

// Failure returns why the database could not be opened in the background,
// false when it is open or not meant to be.
func (h *Holder) Failure(name string) (Failure, bool) {
	for _, f := range h.Failures() {
		if f.Name == name {
			return f, true
		}
	}
	return Failure{}, false
}

// Forget stops trying to open a database that failed to open.
func (h *Holder) Forget(name string) {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.forget(name)
	h.mu.Unlock()
}

// forget is Forget; h.mu is held.
func (h *Holder) forget(name string) {
	h.failed = slices.DeleteFunc(h.failed, func(f *Failure) bool { return f.Name == name })
}

// retry tries the databases that failed to open again, each when it is due,
// until all are open or ctx ends.
func (h *Holder) retry(ctx context.Context) {
	for {
		var next *Failure
		for _, f := range h.Failures() {
			if next == nil || f.Next.Before(next.Next) {
				next = &f
			}
		}
		if next == nil {
			return
		}
		t := time.NewTimer(time.Until(next.Next))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		h.retryOne(ctx, next)
	}
}

func (h *Holder) retryOne(ctx context.Context, last *Failure) {
	wanted, err := h.try(ctx, last.Name, errors.Is(last.Err, errWrongSecret))
	if ctx.Err() != nil {
		return
	}
	if errors.Is(err, ErrOpen) {
		err = nil // opened from the web UI meanwhile
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	i := slices.IndexFunc(h.failed, func(f *Failure) bool { return f.Name == last.Name })
	if i < 0 {
		return // opened, or no longer wanted
	}
	if !wanted {
		h.forget(last.Name)
		h.st.SetBackground(last.Name, last.Label, false)
		slog.Info("the configuration file no longer keeps the database open in the background", "db", last.Name)
		return
	}
	if err == nil {
		h.forget(last.Name)
		return
	}
	f := h.failed[i]
	if err.Error() != f.Err.Error() {
		slog.Error("a database still cannot be kept open in the background", "db", f.Name, "name", f.Label, "err", err)
	}
	f.Err, f.wait = err, min(2*f.wait, RetryMax)
	f.Next = time.Now().Add(f.wait)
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
	label := h.label(name)
	if err := h.add(ctx, name, secret, false); err != nil {
		if errors.Is(err, ErrOpen) {
			return err
		}
		return fmt.Errorf("database %q (%s): %w", label, name, err)
	}
	return nil
}

func (h *Holder) add(ctx context.Context, name string, secret []byte, quiet bool) error {
	h.opening.Lock()
	defer h.opening.Unlock()
	label := h.label(name)
	h.mu.Lock()
	_, dup := h.byKey[name]
	h.mu.Unlock()
	if dup {
		return ErrOpen
	}
	d, err := open(ctx, h.st, name, label, secret, quiet)
	if err != nil {
		return err
	}
	h.mu.Lock()
	h.forget(name)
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

// errWrongSecret means that the secret in the configuration file opens none
// of the database's unlock methods.
var errWrongSecret = errors.New("the configured password is wrong")

func open(ctx context.Context, st *store.Store, name, label string, secret []byte, quiet bool) (*Database, error) {
	hd, err := st.Acquire(ctx, name)
	if err != nil {
		return nil, err
	}
	kr, m, err := hd.UnlockConfigured(ctx, secret)
	if err != nil {
		if errors.Is(err, pki.ErrWrongPassword) {
			if !quiet {
				hd.AuditFailure(ctx, "database.unlock_failed", 0, "background")
			}
			err = errWrongSecret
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
	d.ocsp.Store(nil)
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

// Databases returns the background databases, in configuration order but
// for those opened later.
func (h *Holder) Databases() []*Database {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]*Database(nil), h.dbs...)
}

// TickInterval is how often the background work runs without a change:
// it catches CRLs and OCSP responders whose half validity passed and
// entries that aged out.
var TickInterval = time.Minute

// Run does the background CA work of every database, including those
// added later, until ctx ends: after each change to a database and every
// TickInterval, it signs the CRLs that are due (store.Handle.SignDueCRLs).
// It also tries the databases again that Open could not open.
// It returns when ctx ends and that work stopped.
func (h *Holder) Run(ctx context.Context) {
	h.mu.Lock()
	h.ctx = ctx
	for _, d := range h.dbs {
		h.start(d)
	}
	h.mu.Unlock()
	h.retry(ctx)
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
		// On its own, so that a revocation does not wait for CRLs to be
		// signed.
		var ocsp sync.WaitGroup
		ocsp.Go(func() { d.follow(ctx, jobOCSP, d.updateOCSP) })
		d.follow(ctx, jobSign, d.sign)
		ocsp.Wait()
	}()
}

// sign does the CA work that is due: CRLs, and the certificates that sign
// OCSP responses. New certificates alone make nothing due, so between two
// ticks they do not have it look at every CRL again.
// It reports whether it looked.
func (d *Database) sign(ctx context.Context, kr *vault.Keyring, tick bool) (bool, error) {
	snap, err := d.Handle.Snapshot(ctx)
	if err == nil {
		if !tick && snap.Gen == d.signed {
			return false, nil
		}
		d.signed = snap.Gen
	}
	_, rerr := d.Handle.RenewOCSPResponders(ctx, kr, time.Now())
	if rerr != nil && ctx.Err() == nil {
		slog.Error("background OCSP responder check failed", "db", d.Name, "err", rerr)
	}
	_, serr := d.Handle.SignDueCRLs(ctx, kr, time.Now())
	if serr != nil && ctx.Err() == nil {
		slog.Error("background CRL check failed", "db", d.Name, "err", serr)
	}
	return true, errors.Join(rerr, serr, d.Handle.AutoFailures())
}

func (d *Database) updateOCSP(ctx context.Context, kr *vault.Keyring, _ bool) (bool, error) {
	x, err := d.Handle.OCSPIndex(ctx, kr, d.ocsp.Load(), time.Now())
	if err != nil {
		if ctx.Err() == nil {
			slog.Error("reading the certificates for OCSP failed", "db", d.Name, "err", err)
		}
		return true, err
	}
	d.ocsp.Store(x)
	return true, nil
}

// job is work that follow calls. It reports whether it did anything and what
// went wrong.
type job func(ctx context.Context, kr *vault.Keyring, tick bool) (bool, error)

// runJob calls do and records how it went. A panic, say over a certificate
// nobody expected, is an error of this database: it must not end the server
// and with it every other database.
func (d *Database) runJob(ctx context.Context, name string, do job, kr *vault.Keyring, tick bool) {
	did, err := func() (did bool, err error) {
		defer func() {
			if p := recover(); p != nil {
				slog.Error("background work panicked", "db", d.Name, "job", name, "panic", p, "stack", string(debug.Stack()))
				did, err = true, fmt.Errorf("internal error: %v", p)
			}
		}()
		return do(ctx, kr, tick)
	}()
	if did && ctx.Err() == nil {
		d.ran(name, err)
	}
}

// follow calls do at once, after every change to the database and every
// TickInterval until ctx ends; tick says that it is not for a change.
func (d *Database) follow(ctx context.Context, name string, do job) {
	changed := d.Handle.Watch()
	defer d.Handle.Unwatch(changed)
	t := time.NewTicker(TickInterval)
	defer t.Stop()
	tick := true
	for {
		if kr := d.Keyring(); kr != nil {
			d.runJob(ctx, name, do, kr, tick)
		}
		tick = false
		select {
		case <-ctx.Done():
			return
		case <-changed:
		case <-t.C:
			tick = true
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
	h.dbs, h.byKey, h.failed = nil, map[string]*Database{}, nil
	h.mu.Unlock()
	for _, d := range dbs {
		d.close()
	}
}
