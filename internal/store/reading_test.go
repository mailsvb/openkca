package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/vault"
)

func emptyStore(t *testing.T) *Store {
	t.Helper()
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// files lists what the data folder has.
func files(t *testing.T, s *Store) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(s.Dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			out = append(out, p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func read(t *testing.T, s *Store, filename string, data []byte) string {
	t.Helper()
	name, err := s.Read(t.Context(), filename, bytes.NewReader(data), 1<<30)
	if err != nil {
		t.Fatalf("%s: %v", filename, err)
	}
	return name
}

// TestReadXCA converts XCA databases in memory. The data folder stays
// empty, and the result lasts as long as somebody has it open.
func TestReadXCA(t *testing.T) {
	ctx := context.Background()
	s := emptyStore(t)
	for _, file := range []string{"sample", "schema8", "variants"} {
		data, err := os.ReadFile(filepath.Join(fixtures, file+".xdb"))
		if err != nil {
			t.Fatal(err)
		}
		name := read(t, s, file+".xdb", data)
		info, err := s.Lookup(ctx, name)
		if name != file || err != nil || !info.ReadOnly || !info.XCA || info.Label != file+".xdb" || info.Status != Upgradable {
			t.Fatalf("%s is %q, %+v, %v", file, name, info, err)
		}
		if _, err := s.Acquire(ctx, name); err == nil {
			t.Error("open before it is converted")
		}
		if _, err := s.StartImport(ctx, name, []byte("wrong"), testKDF); err == nil {
			t.Error("a wrong password converts")
		}
		c, err := s.StartImport(ctx, name, fixturePassword, testKDF)
		if err != nil {
			t.Fatal(err)
		}
		<-c.Finished()
		kr, rep, err := c.Result()
		if err != nil || rep.Target != name || rep.Items == 0 {
			t.Fatalf("%s: %+v %v", file, rep, err)
		}
		kr.Wipe()
		h, err := s.Acquire(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		if kr, err = h.Unlock(ctx, fixturePassword); err != nil {
			t.Fatal(err)
		}
		kr.Wipe()
		// Again while the first result is there: the same database, with a
		// keyring that fits.
		c2, err := s.StartImport(ctx, name, fixturePassword, testKDF)
		if err != nil {
			t.Fatal(err)
		}
		<-c2.Finished()
		kr, rep2, err := c2.Result()
		if err != nil || rep2.Target != name {
			t.Fatalf("%s again: %+v, %v", file, rep2, err)
		}
		if err := verifyConverted(ctx, h.DB.SQL, fixturePassword, kr, rep.Items); err != nil {
			t.Errorf("the keyring of the second conversion: %v", err)
		}
		kr.Wipe()
		c.expire() // as after conversionKeep
		c2.expire()
		if _, err := h.Snapshot(ctx); err != nil {
			t.Errorf("%s: %v", file, err)
		}
		if _, err := h.Backup(ctx); err == nil {
			t.Error("a backup was made")
		}
		h.Release()
		if _, err := s.Acquire(ctx, name); err == nil {
			t.Error("still open after it was closed")
		}
	}
	if l := files(t, s); len(l) != 0 {
		t.Errorf("the data folder has %v", l)
	}
}

// schema12 takes the database file data back to schema 12, and to WAL mode
// as another program may leave it.
func schema12(t *testing.T, data []byte) []byte {
	t.Helper()
	path := filepath.Join(t.TempDir(), "old.okca")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	sdb, err := sql.Open("sqlite", dsn(path, false))
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		"DROP TABLE blocked_keys",
		"DROP INDEX acme_accounts_binding_key",
		"ALTER TABLE acme_accounts DROP COLUMN binding_key",
		"ALTER TABLE acme_eab_keys DROP COLUMN expires",
		"ALTER TABLE acme_eab_keys DROP COLUMN max_accounts",
		"ALTER TABLE acme_eab_keys DROP COLUMN registered",
		"ALTER TABLE acme_eab_keys DROP COLUMN names",
		"ALTER TABLE acme_eab_keys DROP COLUMN profiles",
		"ALTER TABLE acme_eab_keys DROP COLUMN last_used",
		"ALTER TABLE acme_eab_keys DROP COLUMN revoked",
		"UPDATE settings SET value='12' WHERE key='schema'",
		"PRAGMA journal_mode=WAL",
	} {
		if _, err := sdb.Exec(stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	sdb.Close()
	old, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if old[18] != 2 {
		t.Fatal("the older database is not in WAL mode")
	}
	return old
}

// TestReadOKCA: databases of OpenKCA's own format, also of an older schema.
func TestReadOKCA(t *testing.T) {
	ctx := context.Background()
	s := emptyStore(t)
	if err := s.Create(ctx, "native", testPassword, testKDF); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.Dir, "native"+ExtOKCA)
	current, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	before := files(t, s)
	for i, data := range [][]byte{current, schema12(t, current)} {
		want := []string{"native-1", "native-2"}[i]
		name := read(t, s, `C:\Users\sven\native.okca`, data)
		info, err := s.Lookup(ctx, name)
		if name != want || err != nil || !info.ReadOnly || info.XCA || info.Label != "native.okca" || info.Status != Supported {
			t.Fatalf("%q, %+v, %v", name, info, err)
		}
		if again := read(t, s, "renamed.okca", data); again != name {
			t.Errorf("the same file again is %q", again)
		}
		if _, err := s.ReadSnapshot(ctx, name); !errors.Is(err, ErrNotCurrent) {
			t.Errorf("counting a closed database: %v", err)
		}
		h, err := s.Acquire(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		h2, err := s.Acquire(ctx, name)
		if err != nil || h2 != h || !h.ReadOnly {
			t.Fatalf("open twice: %v, %v", h2 == h, err)
		}
		h2.Release()
		if v, _, err := db.ReadSchema(ctx, h.DB.SQL); v != db.Schema || err != nil {
			t.Errorf("schema %d, %v", v, err)
		}
		// A page that the user leaves cancels its queries. In memory, the
		// connection is the database.
		cancelled, cancel := context.WithCancel(ctx)
		rows, err := h.DB.SQL.QueryContext(cancelled, "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n) SELECT i FROM n")
		if err != nil {
			t.Fatal(err)
		}
		rows.Next()
		cancel()
		for rows.Next() {
		}
		rows.Close()
		kr, err := h.Unlock(ctx, testPassword)
		if err != nil {
			t.Fatal(err)
		}
		kr.Wipe()
		if _, err := s.ReadSnapshot(ctx, name); err != nil {
			t.Error(err)
		}
		h.Release()
		if h, err = s.Acquire(ctx, name); err != nil { // from the file again
			t.Fatal(err)
		}
		h.Release()
	}
	if after := files(t, s); len(after) != len(before) {
		t.Errorf("the data folder has %v", after)
	}
	if b, _ := os.ReadFile(path); !bytes.Equal(b, current) {
		t.Error("the database in the data folder changed")
	}

	// The names are taken, for new databases and copies, too.
	if err := s.Create(ctx, "NATIVE-1", testPassword, testKDF); !errors.Is(err, ErrExists) {
		t.Errorf("creating a database of the same name: %v", err)
	}
	if name, err := s.Upload(ctx, "native-2.okca", bytes.NewReader(current), 1<<30); err != nil || name != "native-2-1" {
		t.Errorf("importing one of the same name: %q, %v", name, err)
	}
}

func TestReadRefused(t *testing.T) {
	s := emptyStore(t)
	for file, want := range map[string]Status{"garbage.xdb": Invalid, "legacy.xdb": Legacy, "newer.xdb": Newer} {
		data, err := os.ReadFile(filepath.Join(fixtures, file))
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.Read(t.Context(), file, bytes.NewReader(data), 1<<30)
		var rej *RejectedError
		if !errors.As(err, &rej) || rej.Status != want {
			t.Errorf("%s: %v", file, err)
		}
	}
	if _, err := s.Read(t.Context(), "x.xdb", bytes.NewReader(make([]byte, 101)), 100); !errors.Is(err, ErrTooLarge) {
		t.Errorf("too large: %v", err)
	}
	if infos, _ := s.Scan(t.Context()); len(infos) != 0 {
		t.Errorf("refused files are listed: %v", infos)
	}
	// A conversion that fails leaves nothing open.
	data, err := os.ReadFile(filepath.Join(fixtures, "sample.xdb"))
	if err != nil {
		t.Fatal(err)
	}
	name := read(t, s, "sample.xdb", data)
	if _, _, err := s.Import(t.Context(), name, fixturePassword, vault.Params{}); err == nil {
		t.Error("converted without key derivation parameters")
	}
	if len(s.open) != 0 {
		t.Errorf("%d databases are open", len(s.open))
	}
}

func TestReadingLabel(t *testing.T) {
	for in, want := range map[string]string{`C:\a\b.xdb`: "b.xdb", "/home/x/ä.okca": "ä.okca", "a\nb": "ab"} {
		if got := readingLabel(in); got != want {
			t.Errorf("readingLabel(%q) = %q, want %q", in, got, want)
		}
	}
}
