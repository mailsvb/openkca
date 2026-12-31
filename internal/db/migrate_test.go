package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mailsvb/openkca/internal/audit"
	"github.com/mailsvb/openkca/internal/tmpl"
	_ "modernc.org/sqlite"
)

// testDSN opens a new file with foreign keys on, as package store does:
// a migration that drops a table others refer to behaves differently
// without them.
func testDSN(t *testing.T, name string) string {
	t.Helper()
	return "file:" + filepath.Join(t.TempDir(), name) + "?_pragma=foreign_keys(1)"
}

func newDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", testDSN(t, "t.okca"))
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

// estOnly is the connectors table as schemas 2 to 4 wrote it.
func estOnly(t *testing.T, stmt string) string {
	t.Helper()
	if stmt != connectorsDDL("connectors") {
		return stmt
	}
	old := strings.Replace(stmt, "('est', 'acme')", "('est')", 1)
	if old == stmt {
		t.Fatal("the fixture's connectors table is the current one")
	}
	return old
}

// auditDDL6 is the audit log as schemas 1 to 6 wrote it.
var auditDDL6 = []string{
	`CREATE TABLE audit (
		id        INTEGER PRIMARY KEY AUTOINCREMENT,
		at        TEXT NOT NULL,
		action    TEXT NOT NULL,
		item      INTEGER,
		item_uuid TEXT NOT NULL DEFAULT '',
		item_name TEXT NOT NULL DEFAULT '',
		detail    TEXT NOT NULL DEFAULT '',
		client    TEXT NOT NULL DEFAULT ''
	)`,
	`CREATE INDEX audit_item ON audit (item)`,
	`CREATE INDEX audit_item_uuid ON audit (item_uuid)`,
	`CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END`,
	`CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END`,
}

// oldDDL is ddl as before schema 7: the old audit log, and no OCSP setting
// of a CA.
func oldDDL() []string {
	out := slices.Clone(ddl)
	const col = ",\n\t\tocsp       TEXT NOT NULL DEFAULT 'unknown' CHECK (ocsp IN ('unknown', 'revoked', 'unauthorized', 'off'))"
	n := 0
	for i := range out {
		if s := strings.Replace(out[i], col, "", 1); s != out[i] {
			out[i] = s
			n++
		}
	}
	if n != 1 {
		panic("the OCSP setting is not where the tests expect it")
	}
	return append(out, auditDDL6...)
}

// schema1DB creates a database as schema 1 wrote it: without the
// connectors table and the certificates' connector column.
func schema1DB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", testDSN(t, "v1.okca"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	for _, stmt := range oldDDL() {
		if stmt == connectorsDDL("connectors") {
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
	if got := snap.ConnectorByLabel(ConnectorEST, "devices"); got == nil || got.ID != c.ID || got.UUID == "" || !got.Enabled {
		t.Fatalf("connector after migration: %+v", got)
	}
}

// schema2DB creates a database as schema 2 wrote it: unlock methods without
// the server_passkey type. It holds a password, a passkey and a backup code.
func schema2DB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", testDSN(t, "v2.okca"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	for _, stmt := range oldDDL() {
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
		if _, err := db.Exec(estOnly(t, stmt)); err != nil {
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

// schema4DB creates a database as schema 4 wrote it: without ACME.
func schema4DB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", testDSN(t, "v4.okca"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	for _, stmt := range append(oldDDL(), fmt.Sprintf("PRAGMA application_id = %d", ApplicationID),
		"INSERT INTO settings (key, value) VALUES ('schema', '4')") {
		if _, err := db.Exec(estOnly(t, stmt)); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

// TestMigrateACME checks that recreating the connectors table keeps every
// row and the certificates' links to them, and that the result is what a
// new database has.
func TestMigrateACME(t *testing.T) {
	ctx := context.Background()
	sdb := schema4DB(t)
	for _, stmt := range []string{
		`INSERT INTO connectors (id, uuid, type, name, label, enabled, config, created, modified, last_used) VALUES
			(3, '00000000-0000-7000-8000-000000000003', 'est', 'A', 'a', 1, '{"version":1}', '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z', '2026-01-03T00:00:00Z'),
			(7, '00000000-0000-7000-8000-000000000007', 'est', 'B', 'b', 0, '{}', '2026-02-01T00:00:00Z', '2026-02-02T00:00:00Z', NULL)`,
		`INSERT INTO items (id, uuid, type, name, created) VALUES
			(1, '00000000-0000-7000-8000-000000000011', 'cert', 'one', '2026-01-01T00:00:00Z'),
			(2, '00000000-0000-7000-8000-000000000012', 'cert', 'two', '2026-01-01T00:00:00Z'),
			(3, '00000000-0000-7000-8000-000000000013', 'cert', 'none', '2026-01-01T00:00:00Z')`,
		`INSERT INTO certs (item, der, fingerprint, subject, issuer_name, key_fingerprint, serial, not_before, not_after, connector) VALUES
			(1, x'01', x'01', x'01', x'01', x'01', '1', 'x', 'x', 7),
			(2, x'02', x'02', x'02', x'02', x'02', '2', 'x', 'x', 3),
			(3, x'03', x'03', x'03', x'03', x'03', '3', 'x', 'x', NULL)`,
	} {
		if _, err := sdb.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	dump := func(query string) string {
		t.Helper()
		var out string
		if err := sdb.QueryRow(query).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	const rows = `SELECT group_concat(concat_ws('|', id, uuid, type, name, label, ifnull(ca, '-'), enabled, config, created, modified,
		ifnull(last_used, '-')), char(10)) FROM (SELECT * FROM connectors ORDER BY id)`
	const links = `SELECT group_concat(item || '=' || ifnull(connector, '-'), ' ') FROM (SELECT * FROM certs ORDER BY item)`
	const objects = `SELECT group_concat(type || ' ' || name, char(10)) FROM (SELECT type, name FROM sqlite_master ORDER BY type, name)`
	before := dump(rows)
	if changed, err := Migrate(ctx, sdb, func() error { return nil }); err != nil || !changed {
		t.Fatalf("migrate: %v %v", changed, err)
	}
	d := &DB{SQL: sdb}
	if after := dump(rows); after != before {
		t.Errorf("connectors changed:\n%s\n%s", before, after)
	}
	if got := dump(links); got != "1=7 2=3 3=-" {
		t.Errorf("certificate links after the rebuild: %s", got)
	}
	var fresh string
	if err := newDB(t).QueryRow(objects).Scan(&fresh); err != nil {
		t.Fatal(err)
	}
	if got := dump(objects); got != fresh {
		t.Errorf("tables, indexes and triggers after the migration:\n%s\nin a new database:\n%s", got, fresh)
	}
	if n := dump("SELECT COUNT(*) FROM pragma_foreign_key_check"); n != "0" {
		t.Errorf("%s foreign key violations", n)
	}
	c := &Connector{Type: ConnectorACME, Name: "C", Label: "c", Config: "{}"}
	if err := d.Write(ctx, func(tx *Tx) error { return tx.InsertConnector(ctx, c) }); err != nil || c.ID != 8 {
		t.Errorf("next connector: ID %d, %v", c.ID, err)
	}
	// The link still follows the table: deleting a connector clears it.
	if err := d.Write(ctx, func(tx *Tx) error { return tx.DeleteConnector(ctx, 7) }); err != nil {
		t.Fatal(err)
	}
	if got := dump(links); got != "1=- 2=3 3=-" {
		t.Errorf("certificate links after a delete: %s", got)
	}
	// Rebuilding again would delete the ACME accounts with the old table.
	if err := d.Write(ctx, func(tx *Tx) error { return rebuildConnectors(ctx, tx) }); err == nil {
		t.Error("the connectors table was rebuilt while ACME tables refer to it")
	}
}

// TestMigrateProofs upgrades a schema 5 database with an account, an order
// and its running check: every row stays as it is.
func TestMigrateProofs(t *testing.T) {
	ctx := context.Background()
	sdb, err := sql.Open("sqlite", testDSN(t, "v5.okca"))
	if err != nil {
		t.Fatal(err)
	}
	sdb.SetMaxOpenConns(1)
	t.Cleanup(func() { sdb.Close() })
	for _, stmt := range slices.Concat(oldDDL(), acmeDDL, acmeAuthzDDL5, []string{
		fmt.Sprintf("PRAGMA application_id = %d", ApplicationID),
		"INSERT INTO settings (key, value) VALUES ('schema', '5')",
		`INSERT INTO connectors (id, uuid, type, name, label, enabled, config, created, modified) VALUES
			(3, '00000000-0000-7000-8000-000000000003', 'acme', 'A', 'a', 1, '{"version":1}', '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z')`,
		`INSERT INTO acme_accounts (id, uuid, connector, status, jwk, thumbprint, created) VALUES
			(5, '00000000-0000-7000-8000-000000000005', 3, 'valid', '{}', 'thumb', '2026-01-01T00:00:00Z')`,
		`INSERT INTO acme_orders (id, uuid, connector, account, status, names, created, expires) VALUES
			(7, '00000000-0000-7000-8000-000000000007', 3, 5, 'pending', '[{"type":"dns","value":"*.a.internal"}]', '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z')`,
		`INSERT INTO acme_authorizations (id, uuid, order_id, type, value, wildcard, status, expires) VALUES
			(9, '00000000-0000-7000-8000-000000000009', 7, 'dns', 'a.internal', 1, 'pending', '2026-01-02T00:00:00Z')`,
		`INSERT INTO acme_challenges (id, uuid, authorization, type, token, status, error, started, next_try, tries) VALUES
			(11, '00000000-0000-7000-8000-000000000011', 9, 'dns-01', 'tok', 'processing', '{"type":"x","detail":"d"}', '2026-01-01T00:00:01Z',
				'2026-01-01T00:00:03Z', '[{"at":"2026-01-01T00:00:02Z","result":"no record"}]'),
			(12, '00000000-0000-7000-8000-000000000012', 9, 'http-01', 'tok2', 'pending', '', NULL, NULL, '[]')`,
	}) {
		if _, err := sdb.Exec(stmt); err != nil {
			t.Fatalf("%v: %s", err, stmt)
		}
	}
	if changed, err := Migrate(ctx, sdb, func() error { return nil }); err != nil || !changed {
		t.Fatalf("migrate: %v %v", changed, err)
	}
	const objects = `SELECT group_concat(type || ' ' || name || ' ' || ifnull(sql, ''), char(10)) FROM
		(SELECT * FROM sqlite_master WHERE name LIKE 'acme_%' ORDER BY type, name)`
	var got, fresh string
	if err := errors.Join(sdb.QueryRow(objects).Scan(&got), newDB(t).QueryRow(objects).Scan(&fresh)); err != nil {
		t.Fatal(err)
	}
	if got != fresh {
		t.Errorf("after the migration:\n%s\nin a new database:\n%s", got, fresh)
	}
	var n int
	if sdb.QueryRow("SELECT COUNT(*) FROM pragma_foreign_key_check").Scan(&n); n != 0 {
		t.Errorf("%d foreign key violations", n)
	}
	o, err := (&DB{SQL: sdb}).ACME().Order(ctx, 3, "00000000-0000-7000-8000-000000000007")
	if err != nil || o == nil || len(o.Authorizations) != 1 || len(o.Authorizations[0].Challenges) != 2 {
		t.Fatalf("order: %+v %v", o, err)
	}
	z := o.Authorizations[0]
	c := z.Challenges[0]
	if z.ID != 9 || z.UUID != "00000000-0000-7000-8000-000000000009" || z.OrderID != 7 || z.AccountID != 5 || !z.Wildcard || z.Advance() ||
		z.Name.Value != "a.internal" || z.Status != ACMEPending || z.Expires.IsZero() {
		t.Errorf("authorization: %+v", z)
	}
	if c.ID != 11 || c.Token != "tok" || c.Status != ACMEProcessing || c.Error == nil || c.Started.IsZero() || c.NextTry.IsZero() ||
		!c.Round.IsZero() || len(c.Tries) != 1 || z.Challenges[1].ID != 12 {
		t.Errorf("challenges: %+v %+v", c, z.Challenges[1])
	}
}

// TestMigrateAudit checks that the audit log keeps its entries, with a
// chain over all of them, and marks the old failures.
func TestMigrateAudit(t *testing.T) {
	ctx := context.Background()
	sdb := schema1DB(t)
	for _, stmt := range []string{
		`INSERT INTO audit (at, action, detail, client) VALUES ('2026-01-01T00:00:00.5Z', 'database.create', '', '')`,
		`INSERT INTO audit (at, action, detail, client) VALUES ('2026-01-02T00:00:00Z', 'database.unlock_failed', 'password', '192.0.2.1')`,
		`INSERT INTO audit (at, action, item, item_uuid, item_name, detail, client) VALUES ('2026-01-03T00:00:00Z', 'key.generate', 7, 'u', 'n', 'EC P-256', '192.0.2.1')`,
	} {
		if _, err := sdb.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	if changed, err := Migrate(ctx, sdb, func() error { return nil }); err != nil || !changed {
		t.Fatalf("migrate: %v %v", changed, err)
	}
	d := &DB{SQL: sdb}
	log, err := d.AuditLog(ctx, 0, 0, 0)
	if err != nil || len(log) != 3 {
		t.Fatalf("%d entries, %v", len(log), err)
	}
	if e := log[0]; e.ID != 3 || e.ItemID != 7 || e.ItemUUID != "u" || e.ItemName != "n" || e.Detail != "EC P-256" || e.Failed() || e.Client != "192.0.2.1" {
		t.Errorf("entry 3 %+v", e)
	}
	if !log[1].Failed() || log[2].Failed() || log[2].At.Nanosecond() != 5e8 {
		t.Errorf("entries %+v", log)
	}
	if rep, err := d.VerifyAudit(ctx); err != nil || !rep.OK() || rep.Entries != 3 {
		t.Errorf("verify %+v %v", rep, err)
	}
	if err := d.Audit(ctx, "database.unlock", 0, ""); err != nil {
		t.Fatal(err)
	}
	if rep, err := d.VerifyAudit(ctx); err != nil || !rep.OK() || rep.Entries != 4 {
		t.Errorf("verify after a new entry %+v %v", rep, err)
	}
	for _, stmt := range []string{"DELETE FROM audit", "UPDATE audit SET detail='x'"} {
		if _, err := sdb.Exec(stmt); err == nil {
			t.Errorf("%s accepted", stmt)
		}
	}
}

// TestMigrateOCSP: a CA of an older file answers "unknown" by default, and
// a migrated file has the tables, columns and rules of a new one.
func TestMigrateOCSP(t *testing.T) {
	ctx := context.Background()
	old := schema1DB(t)
	if changed, err := Migrate(ctx, old, func() error { return nil }); err != nil || !changed {
		t.Fatalf("migrate: %v %v", changed, err)
	}
	columns := func(d *sql.DB) string {
		rows, err := d.Query(`SELECT m.type, m.name, coalesce(c.name, ''), coalesce(c.type, ''), coalesce(c."notnull", 0),
			coalesce(c.dflt_value, ''), coalesce(c.pk, 0)
			FROM sqlite_master m LEFT JOIN pragma_table_info(m.name) c ON m.type = 'table' ORDER BY m.type, m.name, c.name`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out strings.Builder
		for rows.Next() {
			var typ, name, col, ct, dflt string
			var nn, pk int
			if err := rows.Scan(&typ, &name, &col, &ct, &nn, &dflt, &pk); err != nil {
				t.Fatal(err)
			}
			fmt.Fprintln(&out, typ, name, col, ct, nn, dflt, pk)
		}
		return out.String()
	}
	if a, b := columns(old), columns(newDB(t)); a != b {
		t.Errorf("a migrated file differs from a new one:\n%s\n---\n%s", a, b)
	}
	if !strings.Contains(columns(old), "table authorities ocsp TEXT 1 'unknown' 0") {
		t.Error("no OCSP setting")
	}
}

// TestMigrateIndexes: a migrated file has the indexes of a new one, and the
// queries that run often use them.
func TestMigrateIndexes(t *testing.T) {
	ctx := context.Background()
	old := schema1DB(t)
	if changed, err := Migrate(ctx, old, func() error { return nil }); err != nil || !changed {
		t.Fatalf("migrate: %v %v", changed, err)
	}
	fresh := newDB(t)
	indexes := func(d *sql.DB) string {
		var out string
		if err := d.QueryRow(`SELECT group_concat(sql, char(10)) FROM (SELECT sql FROM sqlite_master
			WHERE type='index' AND sql IS NOT NULL ORDER BY name)`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if a, b := indexes(old), indexes(fresh); a != b {
		t.Errorf("a migrated file has other indexes than a new one:\n%s\n---\n%s", a, b)
	}
	for query, index := range map[string]string{
		"UPDATE items SET stamp=2 WHERE stamp=0":                                                 "items_stamp",
		"SELECT MAX(stamp) FROM items":                                                           "items_stamp",
		"SELECT item FROM certs WHERE key=1":                                                     "certs_key",
		"SELECT item FROM requests WHERE key=1":                                                  "requests_key",
		"SELECT item FROM certs WHERE issuer=1 AND serial='01'":                                  "certs_issuer",
		"SELECT item FROM certs WHERE connector=1 AND not_after<'2'":                             "certs_connector",
		"SELECT COUNT(*) FROM acme_orders WHERE status IN ('pending', 'ready') AND expires<='2'": "acme_orders_open",
	} {
		rows, err := fresh.Query("EXPLAIN QUERY PLAN " + query)
		if err != nil {
			t.Fatal(err)
		}
		var plan strings.Builder
		for rows.Next() {
			var id, parent, unused int
			var detail string
			if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
				t.Fatal(err)
			}
			fmt.Fprintln(&plan, detail)
		}
		rows.Close()
		if !slices.Contains(strings.Fields(plan.String()), index) {
			t.Errorf("%s does not use %s: %s", query, index, plan.String())
		}
	}
}

// TestMigrateProfiles upgrades a schema 9 database: ACME connectors get a
// profile with their CA and lifetime, which their open orders keep.
func TestMigrateProfiles(t *testing.T) {
	ctx := context.Background()
	sdb, err := sql.Open("sqlite", testDSN(t, "v9.okca"))
	if err != nil {
		t.Fatal(err)
	}
	sdb.SetMaxOpenConns(1)
	t.Cleanup(func() { sdb.Close() })
	config := func(validity string) string {
		return `{"version":3,"eab":true,"profile":{"Name":"x","Validity":` + validity + `},"backdate":15}`
	}
	uuid := func(n int) string { return fmt.Sprintf("00000000-0000-7000-8000-%012d", n) }
	for _, stmt := range slices.Concat(ddl, audit.DDL, acmeDDL, acmeAuthzDDL, []string{ocspDDL, ocspIndexDDL}, indexDDL, []string{
		fmt.Sprintf("PRAGMA application_id = %d", ApplicationID),
		"INSERT INTO settings (key, value) VALUES ('schema', '9')",
		`INSERT INTO items (id, uuid, type, name, created, trashed) VALUES (1, '` + uuid(1) + `', 'cert', 'CA', '2026-01-01T00:00:00Z', NULL),
			(2, '` + uuid(2) + `', 'cert', 'Trashed CA', '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z')`,
	}) {
		if _, err := sdb.Exec(stmt); err != nil {
			t.Fatalf("%v: %s", err, stmt)
		}
	}
	for i, c := range []struct {
		typ, config string
		ca          any
	}{
		{"acme", config(`{"N":47,"Unit":0,"Midnight":true,"NoExpiry":false}`), 1},
		{"acme", config(`{"N":365,"Unit":0,"Midnight":false,"NoExpiry":true}`), 2},
		{"acme", config(`{"N":2,"Unit":2,"Midnight":false,"NoExpiry":false}`), nil},
		{"acme", `not JSON`, 1},
		{"acme", `{}`, 1},
		{"est", config(`{"N":7,"Unit":1,"Midnight":true,"NoExpiry":false}`), 1},
	} {
		id := i + 1
		if _, err := sdb.Exec(`INSERT INTO connectors (id, uuid, type, name, label, ca, enabled, config, created, modified)
			VALUES (?, ?, ?, 'n', ?, ?, 1, ?, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`, id, uuid(id), c.typ, fmt.Sprint("l", id), c.ca, c.config); err != nil {
			t.Fatal(err)
		}
	}
	for _, stmt := range []string{
		`INSERT INTO acme_accounts (id, uuid, connector, status, jwk, thumbprint, created) VALUES
			(5, '` + uuid(5) + `', 1, 'valid', '{}', 'thumb', '2026-01-01T00:00:00Z')`,
		`INSERT INTO acme_orders (id, uuid, connector, account, status, names, created, expires, finished) VALUES
			(7, '` + uuid(7) + `', 1, 5, 'ready', '[]', '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z', NULL),
			(8, '` + uuid(8) + `', 1, 5, 'invalid', '[]', '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z', '2026-01-01T00:00:00Z')`,
	} {
		if _, err := sdb.Exec(stmt); err != nil {
			t.Fatalf("%v: %s", err, stmt)
		}
	}
	if changed, err := Migrate(ctx, sdb, func() error { return nil }); err != nil || !changed {
		t.Fatalf("migrate: %v %v", changed, err)
	}
	d := &DB{SQL: sdb}
	tx, err := sdb.Begin()
	if err != nil {
		t.Fatal(err)
	}
	var snap Snapshot
	err = loadConnectors(ctx, tx, &snap)
	tx.Rollback()
	if err != nil || len(snap.Connectors) != 6 {
		t.Fatalf("%d connectors, %v", len(snap.Connectors), err)
	}
	for i, want := range []ACMEProfile{
		{"default", true, 1, tmpl.Validity{N: 47}, 0},
		{"default", true, 2, tmpl.Validity{N: 100, Unit: tmpl.Years}, 0},
		{"default", true, 0, tmpl.Validity{N: 2, Unit: tmpl.Years}, 0},
		{"default", true, 1, tmpl.Validity{N: 90}, 0},
		{"default", true, 1, tmpl.Validity{N: 90}, 0},
	} {
		c := snap.Connectors[i]
		if len(c.Profiles) != 1 || c.Profiles[0] != want || c.CAID != 0 || *c.DefaultProfile() != want {
			t.Errorf("connector %d: CA %d, profiles %+v, want %+v", c.ID, c.CAID, c.Profiles, want)
		}
	}
	if got, want := snap.Connectors[0].Config, config(`{"N":90,"Unit":0,"Midnight":false,"NoExpiry":false}`); got != want {
		t.Errorf("settings\n%s\nwant\n%s", got, want)
	}
	if c := snap.Connectors[3]; c.Config != "not JSON" {
		t.Errorf("unreadable settings became %q", c.Config)
	}
	if c := snap.Connectors[5]; c.CAID != 1 || len(c.Profiles) != 0 || !strings.Contains(c.Config, `"N":7,"Unit":1,"Midnight":true`) {
		t.Errorf("EST connector: %+v", c)
	}
	open, err := d.ACME().OrderByID(ctx, 7)
	if err != nil || open.Profile != "default" || open.CAID != 1 || open.Validity != (tmpl.Validity{N: 47}) || open.Asked || !open.RenewFrom.IsZero() {
		t.Errorf("open order %+v %v", open, err)
	}
	if done, err := d.ACME().OrderByID(ctx, 8); err != nil || done.Profile != "default" || done.CAID != 0 {
		t.Errorf("finished order %+v %v", done, err)
	}

	// A connector is saved with its profiles; a CA that is purged leaves them.
	c := snap.Connectors[0]
	c.Profiles = []ACMEProfile{{"pq", true, 2, tmpl.Validity{N: 160, Unit: tmpl.Hours}, 50}, {"default", false, 1, tmpl.Validity{N: 47}, 0}}
	if err := d.Write(ctx, func(tx *Tx) error { return tx.UpdateConnector(ctx, c) }); err != nil {
		t.Fatal(err)
	}
	c.Profiles = append(c.Profiles, ACMEProfile{"PQ", false, 1, tmpl.Validity{N: 1}, 0})
	if err := d.Write(ctx, func(tx *Tx) error { return tx.UpdateConnector(ctx, c) }); err == nil {
		t.Error("two profiles whose names differ only in case")
	}
	if _, err := sdb.Exec("DELETE FROM items WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	var got string
	if err := sdb.QueryRow(`SELECT group_concat(name || is_default || ifnull(ca, '-') || ' ' || valid_n || '/' || valid_unit || '/' || renew_percent, ', ')
		FROM (SELECT * FROM acme_profiles WHERE connector=1 ORDER BY position)`).Scan(&got); err != nil || got != "pq12 160/3/50, default0- 47/0/0" {
		t.Errorf("profiles %q %v", got, err)
	}
	if o, err := d.ACME().OrderByID(ctx, 7); err != nil || o.CAID != 0 {
		t.Errorf("order of a purged CA: %+v %v", o, err)
	}
}

// TestMigrateRenewals upgrades a schema 10 database: orders of another
// profile than the default asked for it.
func TestMigrateRenewals(t *testing.T) {
	ctx := context.Background()
	sdb, err := sql.Open("sqlite", testDSN(t, "v10.okca"))
	if err != nil {
		t.Fatal(err)
	}
	sdb.SetMaxOpenConns(1)
	t.Cleanup(func() { sdb.Close() })
	uuid := func(n int) string { return fmt.Sprintf("00000000-0000-7000-8000-%012d", n) }
	for _, stmt := range slices.Concat(ddl, audit.DDL, acmeDDL, acmeAuthzDDL, []string{ocspDDL, ocspIndexDDL}, indexDDL, acmeProfilesDDL, []string{
		fmt.Sprintf("PRAGMA application_id = %d", ApplicationID),
		"INSERT INTO settings (key, value) VALUES ('schema', '10')",
		`INSERT INTO connectors (id, uuid, type, name, label, created, modified) VALUES (1, '` + uuid(1) + `', 'acme', 'n', 'l', 'x', 'x')`,
		`INSERT INTO acme_profiles (connector, position, name, is_default, valid_n, valid_unit) VALUES (1, 0, 'pq', 0, 1, 0), (1, 1, 'default', 1, 1, 0)`,
		`INSERT INTO acme_accounts (id, uuid, connector, status, jwk, thumbprint, created) VALUES (5, '` + uuid(5) + `', 1, 'valid', '{}', 't', 'x')`,
		`INSERT INTO acme_orders (id, uuid, connector, account, status, names, created, expires, profile) VALUES
			(7, '` + uuid(7) + `', 1, 5, 'ready', '[]', 'x', 'x', 'default'), (8, '` + uuid(8) + `', 1, 5, 'ready', '[]', 'x', 'x', 'pq'),
			(9, '` + uuid(9) + `', 1, 5, 'ready', '[]', 'x', 'x', 'gone'), (10, '` + uuid(10) + `', 1, 5, 'ready', '[]', 'x', 'x', '')`,
	}) {
		if _, err := sdb.Exec(stmt); err != nil {
			t.Fatalf("%v: %s", err, stmt)
		}
	}
	if changed, err := Migrate(ctx, sdb, func() error { return nil }); err != nil || !changed {
		t.Fatalf("migrate: %v %v", changed, err)
	}
	var got string
	if err := sdb.QueryRow("SELECT group_concat(id || '=' || asked, ' ') FROM (SELECT * FROM acme_orders ORDER BY id)").Scan(&got); err != nil || got != "7=0 8=1 9=1 10=0" {
		t.Errorf("asked: %q %v", got, err)
	}
}
