package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/vault"
	"github.com/mailsvb/openkca/internal/xcaimport"
)

// reading is a database opened from a file without importing it (Read):
// its content is only in memory, and so is everything that upgrading or
// converting it makes of it. Neither the file nor the data folder is
// written.
type reading struct {
	info Info
	data []byte // the file
	sum  [sha256.Size]byte
}

// readingPath stands for the path of a database that has no file here.
const readingPath = "memory:"

// openMemory opens a copy of the database file data in memory, or a new one
// for nil. It lives as long as its one connection, so nothing may close
// that before the database.
func openMemory(ctx context.Context, data []byte) (*sql.DB, error) {
	sqldb, err := sql.Open("sqlite", "file::memory:?_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	sqldb.SetMaxOpenConns(1)
	if data == nil {
		return sqldb, nil
	}
	conn, err := sqldb.Conn(ctx)
	if err == nil {
		err = conn.Raw(func(c any) error {
			d, ok := c.(interface{ Deserialize([]byte) error })
			if !ok {
				return fmt.Errorf("the SQLite driver %T reads no database from memory", c)
			}
			return d.Deserialize(data)
		})
		conn.Close() // back to the pool
	}
	if err != nil {
		sqldb.Close()
		return nil, err
	}
	return sqldb, nil
}

// Read takes the database in r, a file called filename, to be opened
// read-only: unlike Upload it does not store it. It is listed until the
// program ends, and its name is returned. The same file again is the same
// database.
func (s *Store) Read(ctx context.Context, filename string, r io.Reader, maxSize int64) (string, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxSize+1))
	if err != nil {
		return "", err
	}
	if int64(len(data)) > maxSize {
		return "", ErrTooLarge
	}
	// A file in WAL mode is read as it is: without its -wal file there is no
	// more, and a database in memory has no such mode.
	if len(data) > 20 && bytes.HasPrefix(data, sqliteMagic) && data[18] == 2 && data[19] == 2 {
		data[18], data[19] = 1, 1
	}
	open := func() (*sql.DB, error) { return openMemory(ctx, data) }
	st, xca, v, detail := classify(ctx, data[:min(len(data), 16)], open, xcaimport.FullCheck)
	if !st.Openable() {
		return "", &RejectedError{Status: st, Detail: detail}
	}
	g := &reading{data: data, sum: sha256.Sum256(data)}
	g.info = Info{Size: int64(len(data)), ModTime: time.Now(), Status: st, XCA: xca, Schema: v.Schema, Methods: v.Methods,
		Label: readingLabel(filename), ReadOnly: true}

	s.confMu.Lock()
	defer s.confMu.Unlock()
	for name, old := range s.readings {
		if old.sum == g.sum {
			return name, nil
		}
	}
	base := SanitizeName(filename)
	for i := 0; i < 1000; i++ {
		name := base
		if i > 0 {
			name = base + "-" + strconv.Itoa(i)
		}
		if s.reserved(name) || exists(filepath.Join(s.Dir, name+ExtOKCA)) || exists(filepath.Join(s.Dir, name+ExtXCA)) {
			continue
		}
		g.info.Name, g.info.Path = name, readingPath+name
		if s.readings == nil {
			s.readings = map[string]*reading{}
		}
		s.readings[name] = g
		return name, nil
	}
	return "", ErrExists
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// readingLabel is the name shown for a file: its own, as it is on the
// user's computer.
func readingLabel(filename string) string {
	name := filepath.Base(strings.ReplaceAll(filename, "\\", "/"))
	r := []rune(strings.Map(func(c rune) rune {
		if c < ' ' {
			return -1
		}
		return c
	}, name))
	return string(r[:min(len(r), 80)])
}

// reading returns a database opened read-only, nil if name is none.
func (s *Store) reading(name string) *reading {
	s.confMu.RLock()
	defer s.confMu.RUnlock()
	return s.readings[name]
}

// readingInfos lists the databases opened read-only.
func (s *Store) readingInfos() []Info {
	s.confMu.RLock()
	defer s.confMu.RUnlock()
	var out []Info
	for _, g := range s.readings {
		out = append(out, g.info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// acquireReading is Acquire for a database opened read-only. An XCA
// database has a handle only while its conversion or a session holds it.
func (s *Store) acquireReading(ctx context.Context, g *reading) (*Handle, error) {
	if h := s.retain(g.info.Path); h != nil {
		return h, nil
	}
	if g.info.XCA {
		return nil, fmt.Errorf("database %s is %s", g.info.Name, g.info.Status)
	}
	sqldb, err := openMemory(ctx, g.data)
	if err != nil {
		return nil, err
	}
	migrated, err := db.Migrate(ctx, sqldb, func() error { return nil }) // the file is the backup
	if err != nil {
		sqldb.Close()
		return nil, err
	}
	if migrated {
		slog.Info("database upgraded in memory", "db", g.info.Name, "from", g.info.Schema, "to", db.Schema)
	}
	return s.serveReading(ctx, g, sqldb)
}

// serveReading makes sqldb the open database of g.
func (s *Store) serveReading(ctx context.Context, g *reading, sqldb *sql.DB) (*Handle, error) {
	d, err := db.Open(ctx, sqldb)
	if err != nil {
		sqldb.Close()
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if h, ok := s.open[g.info.Path]; ok {
		sqldb.Close()
		h.refs++
		return h, nil
	}
	h := &Handle{Name: g.info.Name, DB: d, ReadOnly: true, store: s, refs: 1}
	s.open[g.info.Path] = h
	return h, nil
}

// convertReading converts an XCA database opened read-only, in memory. The
// handle returned keeps the result until the conversion expires.
func (s *Store) convertReading(ctx context.Context, g *reading, src *xcaimport.Source, password []byte,
	p vault.Params, c *Conversion) (*Handle, *vault.Keyring, ConvertReport, error) {
	// The result of an earlier conversion may still be open. It has keys of
	// its own.
	opened := func(h *Handle) (*Handle, *vault.Keyring, ConvertReport, error) {
		kr, err := h.Unlock(ctx, password)
		if err != nil {
			h.Release()
			return nil, nil, ConvertReport{}, err
		}
		return h, kr, ConvertReport{Target: g.info.Name}, nil
	}
	if h := s.retain(g.info.Path); h != nil {
		return opened(h)
	}
	sqldb, err := openMemory(ctx, nil)
	if err != nil {
		return nil, nil, ConvertReport{}, err
	}
	nk, rep, err := convert(ctx, src, sqldb, password, p, c)
	if err != nil {
		sqldb.Close()
		return nil, nil, rep, err
	}
	if err := verifyConverted(ctx, sqldb, password, nk, rep.Items); err != nil {
		nk.Wipe()
		sqldb.Close()
		return nil, nil, rep, fmt.Errorf("verifying the converted database: %w", err)
	}
	h, err := s.serveReading(ctx, g, sqldb)
	if err != nil {
		nk.Wipe()
		return nil, nil, rep, err
	}
	if h.DB.SQL != sqldb { // another one was faster
		nk.Wipe()
		return opened(h)
	}
	rep.Target = g.info.Name
	return h, nk, rep, nil
}
