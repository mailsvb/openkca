package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func newDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "t.okca"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	if err := Create(context.Background(), db, map[string]string{}, nil, nil); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestMigrateCurrent(t *testing.T) {
	db := newDB(t)
	changed, err := Migrate(context.Background(), db, func() error { t.Fatal("backup without migration"); return nil })
	if err != nil || changed {
		t.Fatalf("current schema: %v %v", changed, err)
	}
	if MinMigratable+len(steps) != Schema {
		t.Fatal("migration steps do not match Schema")
	}
}

// TestMigrateSteps runs test-only steps 1 -> 2 -> 3: after a backup, in
// order, in one transaction; a failing step leaves the file as it was.
func TestMigrateSteps(t *testing.T) {
	ctx := context.Background()
	add := func(name string) step {
		return func(ctx context.Context, tx *Tx) error {
			_, err := tx.ExecContext(ctx, "INSERT INTO settings (key, value) VALUES (?, 'x')", name)
			return err
		}
	}
	fail := func(ctx context.Context, tx *Tx) error { return errors.New("boom") }

	db := newDB(t)
	if _, err := db.Exec("UPDATE settings SET value='1' WHERE key='schema'"); err != nil {
		t.Fatal(err)
	}
	if _, err := migrate(ctx, db, func() error { return nil }, []step{add("a"), fail}, 3); err == nil {
		t.Fatal("failing step accepted")
	}
	if s, _, _ := ReadSchema(ctx, db); s != 1 {
		t.Fatalf("schema after a failed migration %d", s)
	}
	var n int
	db.QueryRow("SELECT COUNT(*) FROM settings WHERE key='a'").Scan(&n)
	if n != 0 {
		t.Fatal("failed migration not rolled back")
	}

	if _, err := migrate(ctx, db, func() error { return errors.New("disk full") }, []step{add("a"), add("b")}, 3); err == nil {
		t.Fatal("migrated without a backup")
	}

	backups := 0
	changed, err := migrate(ctx, db, func() error { backups++; return nil }, []step{add("a"), add("b")}, 3)
	if err != nil || !changed || backups != 1 {
		t.Fatalf("migrate: %v %v backups %d", changed, err, backups)
	}
	db.QueryRow("SELECT COUNT(*) FROM settings WHERE key IN ('a', 'b')").Scan(&n)
	if s, _, _ := ReadSchema(ctx, db); s != 3 || n != 2 {
		t.Fatalf("schema %d, %d steps applied", s, n)
	}
	// Newer than the target, and a step list that does not fit: refused.
	if _, err := migrate(ctx, db, func() error { return nil }, []step{add("c")}, 2); err == nil {
		t.Fatal("newer schema migrated")
	}
	if _, err := migrate(ctx, db, func() error { return nil }, nil, 3); err == nil {
		t.Fatal("step list not matching the target accepted")
	}
}

// schema1DB creates a database as schema 1 wrote it: without the
// connectors table and the certificates' connector column.
func schema1DB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "v1.okca"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	for _, stmt := range ddl {
		if stmt == connectorsDDL {
			continue
		}
		stmt = strings.Replace(stmt, ",\n\t\tconnector       INTEGER REFERENCES connectors (id) ON DELETE SET NULL", "", 1)
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(fmt.Sprintf("PRAGMA application_id = %d", ApplicationID)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO settings (key, value) VALUES ('schema', '1')"); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestMigrateConnectors(t *testing.T) {
	ctx := context.Background()
	sdb := schema1DB(t)
	var n int
	sdb.QueryRow("SELECT COUNT(*) FROM pragma_table_info('certs') WHERE name='connector'").Scan(&n)
	if n != 0 {
		t.Fatal("schema 1 fixture has the connector column")
	}
	changed, err := Migrate(ctx, sdb, func() error { return nil })
	if err != nil || !changed {
		t.Fatalf("migrate: %v %v", changed, err)
	}
	d, err := Open(ctx, sdb)
	if err != nil {
		t.Fatal(err)
	}
	c := &Connector{Type: ConnectorEST, Name: "Devices", Label: "devices", Enabled: true, Config: "{}"}
	if err := d.Write(ctx, func(tx *Tx) error { return tx.InsertConnector(ctx, c) }); err != nil {
		t.Fatal(err)
	}
	dup := &Connector{Type: ConnectorEST, Name: "Other", Label: "devices", Config: "{}"}
	if err := d.Write(ctx, func(tx *Tx) error { return tx.InsertConnector(ctx, dup) }); !errors.Is(err, ErrLabelTaken) {
		t.Fatalf("duplicate label: %v", err)
	}
	snap, err := d.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := snap.ConnectorByLabel("devices"); got == nil || got.ID != c.ID || got.UUID == "" || !got.Enabled {
		t.Fatalf("connector after migration: %+v", got)
	}
}

// schema2DB creates a database as schema 2 wrote it: unlock methods without
// the server_passkey type. It holds a password, a passkey and a backup code.
func schema2DB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "v2.okca"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	for _, stmt := range ddl {
		if stmt == unlockMethodsDDL("unlock_methods") {
			stmt = strings.Replace(stmt, "'passkey', 'server_passkey', 'backup_code', 'background'", "'passkey', 'backup_code'", 1)
			stmt = strings.Replace(stmt, "('security_key', 'passkey', 'server_passkey')", "('security_key', 'passkey')", 1)
			if strings.Contains(stmt, "server_passkey") {
				t.Fatal("schema 2 fixture still knows server_passkey")
			}
		}
		if stmt == unlockMethodsOneBackground {
			continue
		}
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	for _, stmt := range []string{
		fmt.Sprintf("PRAGMA application_id = %d", ApplicationID),
		"INSERT INTO settings (key, value) VALUES ('schema', '2')",
		`INSERT INTO unlock_methods (uuid, type, label, created, kdf, wrapped) VALUES
			('00000000-0000-7000-8000-000000000001', 'password', 'Main', '2026-01-01T00:00:00Z', 'k1', x'01')`,
		`INSERT INTO unlock_methods (uuid, type, label, created, last_used, kdf, wrapped, credential_id, public_key, sign_count, prf_salt, transports, aaguid, flags) VALUES
			('00000000-0000-7000-8000-000000000002', 'passkey', 'Phone', '2026-01-02T00:00:00Z', '2026-02-01T00:00:00Z', 'k2', x'02', x'aa', x'bb', 7, x'cc', 'internal', x'dd', 24)`,
		`INSERT INTO unlock_methods (uuid, type, label, created, kdf, wrapped) VALUES
			('00000000-0000-7000-8000-000000000003', 'backup_code', 'Backup code', '2026-01-03T00:00:00Z', 'k3', x'03')`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO unlock_methods (uuid, type, label, created, kdf, wrapped, credential_id, public_key, prf_salt) VALUES
		('00000000-0000-7000-8000-000000000009', 'server_passkey', 'Mac', '2026-01-04T00:00:00Z', 'k', x'09', x'01', x'02', x'03')`); err == nil {
		t.Fatal("schema 2 fixture accepts server_passkey")
	}
	return db
}

func TestMigrateServerPasskey(t *testing.T) {
	ctx := context.Background()
	sdb := schema2DB(t)
	dump := func() string {
		t.Helper()
		rows, err := sdb.Query("SELECT " + methodCols + " FROM unlock_methods ORDER BY id")
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var b strings.Builder
		for rows.Next() {
			m, err := scanMethod(rows)
			if err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&b, "%+v\n", m)
		}
		return b.String()
	}
	before := dump()
	changed, err := Migrate(ctx, sdb, func() error { return nil })
	if err != nil || !changed {
		t.Fatalf("migrate: %v %v", changed, err)
	}
	if s, _, _ := ReadSchema(ctx, sdb); s != Schema {
		t.Fatalf("schema %d after migration", s)
	}
	if after := dump(); after != before {
		t.Fatalf("methods changed by the migration:\n%s\n%s", before, after)
	}
	d, err := Open(ctx, sdb)
	if err != nil {
		t.Fatal(err)
	}
	m := UnlockMethod{UUID: "00000000-0000-7000-8000-000000000004", Type: "server_passkey", Label: "Mac",
		KDF: "k4", Wrapped: []byte{4}, CredentialID: []byte{0xee}, PublicKey: []byte{1}, PRFSalt: []byte{2}}
	if err := d.Write(ctx, func(tx *Tx) error { return tx.InsertUnlockMethod(ctx, &m) }); err != nil {
		t.Fatalf("server passkey after migration: %v", err)
	}
	if got, err := d.UnlockMethodByCredential(ctx, []byte{0xee}); err != nil || !got.ServerPasskey() || !got.WebAuthn() {
		t.Fatalf("server passkey read back: %+v %v", got, err)
	}
	// The table's rules came along: credentials required, one backup code,
	// fixed UUIDs, unique credential IDs.
	for name, stmt := range map[string]string{
		"server passkey without credential": `INSERT INTO unlock_methods (uuid, type, label, created, kdf, wrapped) VALUES
			('00000000-0000-7000-8000-000000000005', 'server_passkey', 'X', '2026-01-05T00:00:00Z', 'k', x'05')`,
		"second backup code": `INSERT INTO unlock_methods (uuid, type, label, created, kdf, wrapped) VALUES
			('00000000-0000-7000-8000-000000000006', 'backup_code', 'Backup code', '2026-01-06T00:00:00Z', 'k', x'06')`,
		"changed uuid": `UPDATE unlock_methods SET uuid='00000000-0000-7000-8000-000000000007' WHERE type='password'`,
		"duplicate credential": `INSERT INTO unlock_methods (uuid, type, label, created, kdf, wrapped, credential_id, public_key, prf_salt) VALUES
			('00000000-0000-7000-8000-000000000008', 'passkey', 'Y', '2026-01-08T00:00:00Z', 'k', x'08', x'aa', x'01', x'02')`,
	} {
		if _, err := sdb.Exec(stmt); err == nil {
			t.Errorf("%s accepted after the migration", name)
		}
	}
	// New rows continue after the copied IDs.
	var maxID int64
	sdb.QueryRow("SELECT MAX(id) FROM unlock_methods").Scan(&maxID)
	if m.ID != 4 || maxID != 4 {
		t.Fatalf("new method id %d, max %d", m.ID, maxID)
	}
	// Schema 4: one background method.
	bg := `INSERT INTO unlock_methods (uuid, type, label, created, kdf, wrapped) VALUES
		('00000000-0000-7000-8000-00000000000%s', 'background', 'Background', '2026-01-09T00:00:00Z', 'k', x'09')`
	if _, err := sdb.Exec(fmt.Sprintf(bg, "a")); err != nil {
		t.Fatalf("background method after the migration: %v", err)
	}
	if _, err := sdb.Exec(fmt.Sprintf(bg, "b")); err == nil {
		t.Fatal("second background method accepted")
	}
}
