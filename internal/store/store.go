// Package store manages the data folder: it classifies files, lists the
// databases in it and hands out shared handles to open databases. It is the
// only package that opens database files.
package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gofrs/flock"
	_ "modernc.org/sqlite" // registers the "sqlite" driver

	"github.com/mailsvb/openkca/internal/audit"
	"github.com/mailsvb/openkca/internal/cadir"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/index"
	"github.com/mailsvb/openkca/internal/keyprovider"
	"github.com/mailsvb/openkca/internal/publish"
	"github.com/mailsvb/openkca/internal/xcaimport"
)

// Status is the classifier's verdict for one file.
type Status string

const (
	Supported  Status = "supported"  // an OpenKCA database (.okca) of the current schema
	Upgradable Status = "upgradable" // an XCA database (.xdb): imported after login
	Outdated   Status = "outdated"   // XCA schema below 5: refused
	Newer      Status = "newer"      // a newer XCA or OpenKCA schema: refused
	Legacy     Status = "legacy"     // pre-2.0 XCA binary format: refused
	Invalid    Status = "invalid"    // not an XCA or OpenKCA database
	Missing    Status = "missing"    // listed in the configuration file, but there is no such file
)

// Openable reports whether a database with this status can be logged into.
func (s Status) Openable() bool { return s == Supported || s == Upgradable }

// File extensions: OpenKCA databases, and XCA databases waiting to be
// imported.
const (
	ExtOKCA = ".okca"
	ExtXCA  = ".xdb"
)

var sqliteMagic = []byte("SQLite format 3\x00")

// Info describes one database file in the data folder.
type Info struct {
	Name    string // an OpenKCA database's name (file name without .okca), or an XCA file's name with .xdb
	Path    string
	Size    int64
	ModTime time.Time
	Status  Status
	XCA     bool   // an .xdb file to import
	Schema  int    // OpenKCA's schema, or XCA's for an .xdb file
	Detail  string // why a file is invalid
	// Methods counts an OpenKCA database's unlock methods by type (read
	// before login: only types are shown, nothing secret).
	Methods map[string]int

	Label      string // the name shown in the UI: the configured name, else Name
	Configured bool   // listed in the configuration file
	Background bool   // OpenKCA keeps it open on its own (configured with a password)
	ReadOnly   bool   // opened from a file without importing it (Read): it has none in the data folder
}

// HasWebAuthn reports whether the database has a security key, passkey
// or server passkey.
func (i Info) HasWebAuthn() bool {
	return i.Methods["security_key"]+i.Methods["passkey"]+i.Methods["server_passkey"] > 0
}

// HasServerPasskey reports whether a server passkey opens the database.
func (i Info) HasServerPasskey() bool { return i.Methods["server_passkey"] > 0 }

// HasPassword reports whether a password opens the database; one that has
// only security keys and passkeys has none.
func (i Info) HasPassword() bool { return i.XCA || i.Methods["password"] > 0 }

// HasBackupCode reports whether the database has a backup code.
func (i Info) HasBackupCode() bool { return i.Methods["backup_code"] > 0 }

// Version is the schema setting of a database file and, for an OpenKCA
// database, the number of unlock methods by type.
type Version struct {
	Schema  int
	Methods map[string]int
}

// dsn builds a modernc.org/sqlite connection string, with SQLite's default
// rollback journal. secure_delete overwrites deleted content, so replaced
// or deleted key blobs do not linger in free pages.
func dsn(path string, readOnly bool) string {
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "secure_delete(1)")
	if readOnly {
		q.Set("mode", "ro")
	}
	return "file:" + (&url.URL{Path: path}).EscapedPath() + "?" + q.Encode()
}

// Classify inspects one file by its content: an OpenKCA database, or a file
// xcaimport reads.
func Classify(ctx context.Context, path string, check xcaimport.Check) (st Status, xca bool, v Version, detail string) {
	f, err := os.Open(path)
	if err != nil {
		return Invalid, false, v, err.Error()
	}
	head := make([]byte, 16)
	n, _ := io.ReadFull(f, head)
	f.Close()
	return classify(ctx, head[:n], func() (*sql.DB, error) { return sql.Open("sqlite", dsn(path, true)) }, check)
}

// classify is Classify for a database that begins with head and that open
// opens.
func classify(ctx context.Context, head []byte, open func() (*sql.DB, error), check xcaimport.Check) (st Status, xca bool, v Version, detail string) {
	if bytes.Equal(head, sqliteMagic) {
		if st, v, detail, ok := classifyOKCA(ctx, open, check); ok {
			return st, false, v, detail
		}
	}
	info, err := xcaimport.InspectDB(ctx, head, open, check)
	if err != nil {
		return Invalid, true, v, err.Error()
	}
	v = Version{Schema: info.Schema}
	switch info.Kind {
	case xcaimport.KindXCA:
		return Upgradable, true, v, ""
	case xcaimport.KindOld:
		return Outdated, true, v, ""
	case xcaimport.KindNewer:
		return Newer, true, v, ""
	case xcaimport.KindLegacy:
		return Legacy, true, v, ""
	}
	return Invalid, true, v, "unknown format"
}

// classifyOKCA classifies an OpenKCA database; ok is false when the file is
// not one.
func classifyOKCA(ctx context.Context, open func() (*sql.DB, error), check xcaimport.Check) (st Status, v Version, detail string, ok bool) {
	sqldb, err := open()
	if err != nil {
		return Invalid, v, err.Error(), false
	}
	defer sqldb.Close()
	schema, own, err := db.ReadSchema(ctx, sqldb)
	if !own {
		return Invalid, v, "", false
	}
	v.Schema = schema
	if err != nil {
		return Invalid, v, err.Error(), true
	}
	if err := check.Run(ctx, sqldb); err != nil {
		return Invalid, v, err.Error(), true
	}
	if schema > db.Schema {
		return Newer, v, "", true
	}
	if schema < db.MinMigratable {
		return Invalid, v, "unknown OpenKCA schema", true
	}
	// An older schema from MinMigratable on is upgraded in place when the
	// database is opened (Acquire).
	// A database written before the schema reset of 0.12.0 has no unlock
	// methods.
	types, err := db.MethodTypes(ctx, sqldb)
	v.Methods = types
	if err != nil || len(types) == 0 {
		return Invalid, v, "no unlock methods (a database from a development version before 0.12.0)", true
	}
	return Supported, v, "", true
}

// Store is the data folder and the registry of open databases.
type Store struct {
	Dir string

	mu      sync.Mutex
	open    map[string]*Handle     // by path
	checked map[string]os.FileInfo // the files as they last passed quick_check, by path

	importMu sync.Mutex
	imports  map[string]*Conversion // by source path

	// conf holds the databases of the configuration file by name. Configure
	// sets it before the store is used; SetBackground changes it as the
	// web UI changes the file.
	confMu    sync.RWMutex
	conf      map[string]Configured
	confNames []string // in the order of the configuration
	// readings holds the databases opened read-only by name (confMu).
	readings map[string]*reading

	// BaseURLs are where CRLs and CA certificates are published (config
	// crl.base_urls); set before the store is used.
	BaseURLs []string

	// OCSP says that the publication server, and with it the OCSP
	// responder, runs; set before the store is used.
	OCSP bool

	// OnCRLPublished, if set, is called after a published CRL file
	// changed (package publish); set before the store is used.
	OnCRLPublished func()

	// OnAudit, if set, gets every entry of the databases' audit logs once
	// it is written (sending it to syslog); set before the store is used.
	OnAudit audit.Sink

	// databaseKeys, if set, replaces the provider of the databases' own
	// keys (tests).
	databaseKeys func(*Handle) keyprovider.Provider
}

// Configured is a database listed in the configuration file.
type Configured struct {
	Label      string // the name shown in the UI
	Path       string // the .okca file, inside the data folder (possibly in a subfolder)
	Background bool   // OpenKCA keeps it open on its own
}

// Configure registers the databases of the configuration file. Their name
// in URLs and folders is the file name without .okca; a database in a
// subfolder must not share it with a file directly in the data folder. A
// file that is missing or cannot be opened is logged and stays configured:
// one bad database must not keep the others from being served. It returns
// the names in the order given.
func (s *Store) Configure(ctx context.Context, dbs []Configured) ([]string, error) {
	conf := map[string]Configured{}
	var names []string
	for _, c := range dbs {
		rel, err := filepath.Rel(s.Dir, c.Path)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			return nil, fmt.Errorf("%s: %s is not inside the data folder %s", c.Label, c.Path, s.Dir)
		}
		name, ok := strings.CutSuffix(filepath.Base(c.Path), ExtOKCA)
		if !ok || !ValidName(name) {
			return nil, fmt.Errorf("%s: %s is not a valid database file name (letters, digits, '.', '_', '-', ending in .okca)", c.Label, filepath.Base(c.Path))
		}
		for other := range conf {
			if strings.EqualFold(other, name) {
				return nil, fmt.Errorf("%s: the file name %s is used twice", c.Label, filepath.Base(c.Path))
			}
		}
		if filepath.Dir(c.Path) != s.Dir {
			for _, ext := range []string{ExtOKCA, ExtXCA} {
				if _, err := os.Lstat(filepath.Join(s.Dir, name+ext)); err == nil {
					return nil, fmt.Errorf("%s: %s in the data folder has the same name as %s", c.Label, name+ext, rel)
				}
			}
		}
		if c.Label == "" {
			c.Label = name
		}
		conf[name] = c
		names = append(names, name)
	}
	s.confMu.Lock()
	s.conf, s.confNames = conf, names
	s.confMu.Unlock()
	for _, name := range names {
		if info := s.lookupConfigured(ctx, name); info.Status != Supported {
			slog.Error("a database of the configuration file cannot be opened", "name", info.Label, "path", info.Path,
				"status", info.Status, "detail", info.Detail)
		}
	}
	return names, nil
}

// lookupConfigured is Lookup for a configured database: one whose file is
// missing or cannot be read has a status that says so.
func (s *Store) lookupConfigured(ctx context.Context, name string) Info {
	info, err := s.Lookup(ctx, name)
	if err == nil {
		return info
	}
	c, _ := s.ConfiguredDB(name)
	info = Info{Name: name, Path: c.Path, Status: Invalid, Detail: err.Error(), Label: c.Label, Configured: true, Background: c.Background}
	if errors.Is(err, os.ErrNotExist) {
		info.Status = Missing
	}
	return info
}

// isConfigured reports whether a configured database has this name (in
// any case), which makes the name taken for new databases.
func (s *Store) isConfigured(name string) bool {
	s.confMu.RLock()
	defer s.confMu.RUnlock()
	return s.reserved(name)
}

// reserved is isConfigured with confMu held. The name of a database opened
// read-only is taken, too.
func (s *Store) reserved(name string) bool {
	for n := range s.readings {
		if strings.EqualFold(n, name) {
			return true
		}
	}
	for n := range s.conf {
		if strings.EqualFold(n, name) {
			return true
		}
	}
	return false
}

// ConfiguredDB returns a configured database by name.
func (s *Store) ConfiguredDB(name string) (Configured, bool) {
	s.confMu.RLock()
	defer s.confMu.RUnlock()
	c, ok := s.conf[name]
	return c, ok
}

// SetBackground records whether OpenKCA keeps the database open in the
// background, after the configuration file was changed to match. A
// database not configured yet is added at the end, under label, with its
// file in the data folder.
func (s *Store) SetBackground(name, label string, on bool) {
	s.confMu.Lock()
	defer s.confMu.Unlock()
	c, ok := s.conf[name]
	if !ok {
		c = Configured{Label: label, Path: filepath.Join(s.Dir, name+ExtOKCA)}
		if c.Label == "" {
			c.Label = name
		}
		s.confNames = append(slices.Clone(s.confNames), name)
	}
	c.Background = on
	conf := maps.Clone(s.conf)
	if conf == nil {
		conf = map[string]Configured{}
	}
	conf[name] = c
	s.conf = conf
}

// confNamesList returns the configured database names in order.
func (s *Store) confNamesList() []string {
	s.confMu.RLock()
	defer s.confMu.RUnlock()
	return s.confNames
}

// New returns a Store for dir, creating dir if needed.
func New(dir string) (*Store, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return nil, err
	}
	return &Store{Dir: abs, open: map[string]*Handle{}, checked: map[string]os.FileInfo{}, imports: map[string]*Conversion{}}, nil
}

var nameRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// ValidName reports whether name is an acceptable OpenKCA database name
// (without .okca).
func ValidName(name string) bool {
	lower := strings.ToLower(name)
	return nameRE.MatchString(name) && !strings.HasPrefix(name, ".") &&
		!strings.HasSuffix(lower, ExtOKCA) && !strings.HasSuffix(lower, ExtXCA)
}

// NeedsImport reports whether the database opens with StartImport.
func (s *Store) NeedsImport(name string) bool {
	if g := s.reading(name); g != nil {
		return g.info.XCA
	}
	return IsXCAName(name)
}

// IsXCAName reports whether name addresses an .xdb file ("ca.xdb").
func IsXCAName(name string) bool {
	base, ok := strings.CutSuffix(name, ExtXCA)
	return ok && ValidName(base)
}

// path returns the file of a database name, "" for an invalid name.
func (s *Store) path(name string) string {
	if c, ok := s.ConfiguredDB(name); ok {
		return c.Path
	}
	switch {
	case IsXCAName(name):
		return filepath.Join(s.Dir, name)
	case ValidName(name):
		return filepath.Join(s.Dir, name+ExtOKCA)
	}
	return ""
}

// Scan lists the .okca and .xdb files directly in the data folder and the
// configured databases. Symlinks, subfolders and hidden files are ignored,
// except for configured databases in subfolders. Configured databases come
// first, in the order of the configuration.
func (s *Store) Scan(ctx context.Context) ([]Info, error) {
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		return nil, err
	}
	var out, conf []Info
	for _, name := range s.confNamesList() {
		conf = append(conf, s.lookupConfigured(ctx, name))
	}
	for _, e := range entries {
		var name string
		if base, ok := strings.CutSuffix(e.Name(), ExtOKCA); ok && ValidName(base) {
			name = base
		} else if IsXCAName(e.Name()) {
			name = e.Name()
		} else {
			continue
		}
		if !e.Type().IsRegular() {
			continue
		}
		if _, ok := s.ConfiguredDB(name); ok {
			continue // listed above
		}
		if info, err := s.Lookup(ctx, name); err == nil {
			out = append(out, info)
		}
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return slices.Concat(conf, out, s.readingInfos()), nil
}

// Lookup classifies a single database by name. Every page of the web UI
// does this, so it looks for damage only in a file that is not open here
// and changed since it last passed: that reads the whole file, and nothing
// can be written to it meanwhile.
func (s *Store) Lookup(ctx context.Context, name string) (Info, error) {
	return s.lookup(ctx, name, false)
}

// lookup is Lookup; with always set it looks for damage in any case.
func (s *Store) lookup(ctx context.Context, name string, always bool) (Info, error) {
	if g := s.reading(name); g != nil {
		return g.info, nil
	}
	path := s.path(name)
	if path == "" {
		return Info{}, os.ErrNotExist
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return Info{}, err
	}
	if !fi.Mode().IsRegular() {
		return Info{}, os.ErrNotExist
	}
	check := xcaimport.QuickCheck
	if !always && s.intact(path, fi) {
		check = xcaimport.NoCheck
	}
	st, xca, v, detail := Classify(ctx, path, check)
	if check != xcaimport.NoCheck && st != Invalid {
		s.mu.Lock()
		s.checked[path] = fi // from before the check: a change during it shows
		s.mu.Unlock()
	}
	if xca != IsXCAName(name) && st.Openable() {
		// an OpenKCA database named .xdb or the reverse: not opened by name
		st, detail = Invalid, "file extension does not match the content"
	}
	info := Info{Name: name, Path: path, Size: fi.Size(), ModTime: fi.ModTime(), Status: st, XCA: xca,
		Schema: v.Schema, Detail: detail, Label: name, Methods: v.Methods}
	if c, ok := s.ConfiguredDB(name); ok {
		info.Label, info.Configured, info.Background = c.Label, true, c.Background
	}
	return info, nil
}

// intact reports whether the file needs no check for damage: the database is
// open here, or the file is as it was when it last passed.
func (s *Store) intact(path string, fi os.FileInfo) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.open[path]; ok {
		return true
	}
	old, ok := s.checked[path]
	return ok && old.Size() == fi.Size() && old.ModTime().Equal(fi.ModTime()) && os.SameFile(old, fi)
}

// ErrLocked means another OpenKCA process serves the database.
var ErrLocked = errors.New("database is in use by another OpenKCA process")

// Handle is a shared, reference counted open database.
type Handle struct {
	Name string
	DB   *db.DB
	// ReadOnly means that the database was opened with Read: nothing that is
	// written to it lasts, so the user is offered no changes.
	ReadOnly bool

	store *Store
	lock  *flock.Flock
	refs  int

	mu       sync.Mutex
	snap     *db.Snapshot
	gen      uint64 // of the last full load (db.Snapshot.Gen)
	watchers []chan struct{}

	crlMu     sync.Mutex       // CRLs signed with the CA's defaults, one at a time
	crlFailed map[int64]string // the last recorded failure of automatic CRLs by CA (crlMu)

	ocspMu     sync.Mutex       // issuing OCSP responders on its own, one at a time
	ocspFailed map[int64]string // the last recorded failure of that by CA (ocspMu)
	ocspIssued sync.Map         // "<certificate>/<CA identity>" → whether that CA signed it

	auditMu   sync.Mutex // opening the audit log's key
	auditOpen bool       // the audit log seals its entries (auditMu)

	configured string     // the password slot the configuration file opens (mu)
	methodMu   sync.Mutex // creating the WebAuthn user handle
}

// Acquire opens the named database or returns the already open handle. Each
// Acquire must be paired with Release. A database that is not open yet is
// always checked for damage first.
func (s *Store) Acquire(ctx context.Context, name string) (*Handle, error) {
	if g := s.reading(name); g != nil {
		return s.acquireReading(ctx, g)
	}
	h := s.retain(s.path(name))
	info, err := s.lookup(ctx, name, h == nil)
	if err == nil && (info.Status != Supported || info.XCA) {
		err = fmt.Errorf("database %s is %s", name, info.Status)
	}
	if err != nil {
		if h != nil {
			h.Release()
		}
		return nil, err
	}
	if h != nil {
		return h, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if h, ok := s.open[info.Path]; ok {
		h.refs++
		return h, nil
	}
	lk := flock.New(info.Path + ".lock")
	locked, err := lk.TryLock()
	if err != nil {
		return nil, err
	}
	if !locked {
		return nil, ErrLocked
	}
	sqlDB, err := sql.Open("sqlite", dsn(info.Path, false))
	if err != nil {
		lk.Unlock()
		return nil, err
	}
	sqlDB.SetMaxOpenConns(1) // serialises writes
	migrated, err := db.Migrate(ctx, sqlDB, func() error { return s.backupFile(ctx, info.Path, name) })
	if err != nil {
		sqlDB.Close()
		lk.Unlock()
		return nil, err
	}
	if migrated {
		slog.Info("database upgraded", "db", name, "from", info.Schema, "to", db.Schema)
	}
	d, err := db.Open(ctx, sqlDB)
	if err != nil {
		sqlDB.Close()
		lk.Unlock()
		return nil, err
	}
	h = &Handle{Name: name, DB: d, store: s, lock: lk, refs: 1}
	if s.OnAudit != nil {
		d.OnAudit = func(e db.AuditEntry) { s.OnAudit(name, e) }
	}
	s.open[info.Path] = h
	if err := index.RemoveFiles(s.Dir, name); err != nil {
		slog.Warn("removing the index files of an earlier version failed", "db", name, "err", err)
	}
	return h, nil
}

// retain returns the handle of a database open here with one more
// reference, else nil.
func (s *Store) retain(path string) *Handle {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.open[path]
	if h != nil {
		h.refs++
	}
	return h
}

// Release drops one reference and closes the database with the last one.
func (h *Handle) Release() {
	s := h.store
	s.mu.Lock()
	h.refs--
	if h.refs > 0 {
		s.mu.Unlock()
		return
	}
	for k, v := range s.open {
		if v == h {
			delete(s.open, k)
		}
	}
	h.DB.SQL.Close()
	if h.lock != nil {
		h.lock.Unlock()
	}
	s.mu.Unlock()
}

// Snapshot returns the cached objects, reloading them when MAX(stamp)
// changed. Certificates that were only added are read alone: a connector
// issues them one by one, into a database that may hold very many.
func (h *Handle) Snapshot(ctx context.Context) (*db.Snapshot, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	stamp, err := h.DB.MaxStamp(ctx)
	if err != nil {
		return nil, err
	}
	if h.snap != nil && h.snap.Stamp == stamp {
		return h.snap, nil
	}
	if h.snap != nil {
		snap, err := h.DB.LoadNew(ctx, h.snap)
		if err != nil {
			return nil, err
		}
		if snap != nil {
			h.snap = snap // nothing to publish: no CA and no CRL changed
			return snap, nil
		}
	}
	snap, err := h.DB.Load(ctx)
	if err != nil {
		return nil, err
	}
	h.gen++
	snap.Gen = h.gen
	h.snap = snap
	if h.ReadOnly {
		return snap, nil
	}
	// Every reload means something changed: keep the published CA
	// certificates and CRLs current.
	crlChanged, err := publish.Write(h.store.Dir, h.Name, snap)
	if err != nil {
		slog.Error("publishing CA files failed", "db", h.Name, "err", err)
	}
	if crlChanged && h.store.OnCRLPublished != nil {
		h.store.OnCRLPublished()
	}
	return snap, nil
}

// ErrNotCurrent means a database must be upgraded (opened) before it can
// be read without opening it.
var ErrNotCurrent = errors.New("database is not of the current schema")

// ReadSnapshot reads a database's live objects for statistics, without a
// password: certificates, requests and public keys are stored in the clear.
// An open database is read through its handle; any other is read
// read-only, without the lock, without migrating it and without writing
// publish files. A database of an older schema is ErrNotCurrent.
func (s *Store) ReadSnapshot(ctx context.Context, name string) (*db.Snapshot, error) {
	info, err := s.Lookup(ctx, name)
	if err != nil {
		return nil, err
	}
	if info.Status != Supported || info.XCA {
		return nil, fmt.Errorf("database %s is %s", name, info.Status)
	}
	if h := s.retain(info.Path); h != nil {
		defer h.Release()
		return h.Snapshot(ctx)
	}
	if info.ReadOnly {
		return nil, ErrNotCurrent // not worth loading it just for this
	}
	sqlDB, err := sql.Open("sqlite", dsn(info.Path, true))
	if err != nil {
		return nil, err
	}
	defer sqlDB.Close()
	schema, own, err := db.ReadSchema(ctx, sqlDB)
	if err != nil {
		return nil, err
	}
	if !own || schema != db.Schema {
		return nil, ErrNotCurrent
	}
	return (&db.DB{SQL: sqlDB}).Load(ctx)
}

// CADir returns the folder of a CA of this database by its authority ID
// (db.Authority.UUID): <data-dir>/ca/<database>/<authority ID>/. It
// holds what OpenKCA publishes for the CA (package publish); a renewal
// with the same key keeps it. The folder is not created.
func (h *Handle) CADir(authorityID string) (string, error) {
	return cadir.Path(h.store.Dir, h.Name, authorityID)
}

// changed drops the cached snapshot and reloads it at once, which also
// rewrites the published files.
func (h *Handle) changed(ctx context.Context) {
	h.Invalidate()
	if _, err := h.Snapshot(ctx); err != nil {
		slog.Error("reload after change failed", "db", h.Name, "err", err)
	}
	h.notify()
}

// issued is changed after a write that only added certificates (and
// perhaps used a connector): the cached snapshot is extended.
func (h *Handle) issued(ctx context.Context) {
	if _, err := h.Snapshot(ctx); err != nil {
		slog.Error("reload after issuing failed", "db", h.Name, "err", err)
	}
	h.notify()
}

// Invalidate drops the cached snapshot.
func (h *Handle) Invalidate() {
	h.mu.Lock()
	h.snap = nil
	h.mu.Unlock()
}
