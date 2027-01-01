// Package db reads and writes OpenKCA's database files (.okca): SQLite
// with OpenKCA's own schema. It is the only package that issues SQL against
// an OpenKCA database; reading .xdb files is package xcaimport's job.
//
// Every item has a UUID (items.uuid) next to its integer row ID. The row
// ID links rows inside one database; the UUID is the item's identity
// outside of it and never changes.
//
// A CA certificate's authority row has an authority ID (authorities.uuid)
// naming the CA's folder for its published files, which OpenKCA keeps
// on disk. A new CA gets its certificate's UUID; a renewal with the same
// subject and key that takes over the issued certificates takes over the
// authority ID as well. At most one live CA holds an authority ID: a CA in
// the trash whose authority ID a live CA holds cannot be restored.
//
// The schema stores DER objects as BLOBs with SHA-256 fingerprints, links
// items with foreign keys (certificate to issuer and key, request to key,
// CRL to issuer, CA to default template, revocation to CA), keeps deleted
// items in a trash until they are purged, protects private keys with
// package vault, stores templates as JSON and records changes in an
// append-only audit table.
package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/mailsvb/openkca/internal/audit"
)

// ApplicationID is SQLite's application_id of an OpenKCA database ("okc1").
const ApplicationID = 0x6f6b6331

// Schema is the version this package writes (the "schema" setting). A
// database of an older schema is upgraded by Migrate when it is opened.
// The schema was reset to 1 during development (last for 0.12.0, which
// replaced the single database password with unlock methods); OpenKCA
// databases from before the reset are not supported. Schema 2 added
// connectors (EST) and the issuing connector of a certificate; schema 3
// the server_passkey unlock method (a server passkey that opens the
// database at the server login); schema 4 the background unlock method (a
// random secret in the configuration file that OpenKCA opens the database
// with on its own); schema 5 ACME connectors with their accounts, EAB keys,
// orders, authorizations and challenges; schema 6 authorizations before an
// order (newAuthz) and the rounds in which challenges are checked; schema
// 7 the audit log's outcome, actor, data and hash chain (package audit);
// schema 8 the OCSP responders and what a CA answers about unknown
// certificates; schema 9 indexes for databases with many certificates;
// schema 10 the profiles of ACME connectors, which hold their CAs, and what
// an order was promised; schema 11 when ACME clients should renew and which
// certificate an order replaces; schema 12 the CAA records found for an order
// and dns-persist-01; schema 13 the limits of binding keys and the blocked
// keys.
const Schema = 13

var ddl = []string{
	`CREATE TABLE settings (
		key   TEXT PRIMARY KEY,
		value TEXT NOT NULL
	) WITHOUT ROWID`,
	`CREATE TABLE items (
		id      INTEGER PRIMARY KEY AUTOINCREMENT,
		uuid    TEXT NOT NULL UNIQUE CHECK (length(uuid) = 36 AND uuid = lower(uuid)),
		type    TEXT NOT NULL CHECK (type IN ('key', 'request', 'cert', 'crl', 'template')),
		name    TEXT NOT NULL,
		comment TEXT NOT NULL DEFAULT '',
		source  TEXT NOT NULL DEFAULT 'unknown',
		created TEXT NOT NULL,
		stamp   INTEGER NOT NULL DEFAULT 0,
		trashed TEXT
	)`,
	`CREATE INDEX items_type ON items (type, trashed)`,
	`CREATE TABLE keys (
		item        INTEGER PRIMARY KEY REFERENCES items (id) ON DELETE CASCADE,
		algorithm   TEXT NOT NULL,
		bits        INTEGER NOT NULL,
		spki        BLOB NOT NULL,
		fingerprint BLOB NOT NULL,
		protection  TEXT CHECK (protection IN ('dek', 'password', 'token')),
		private     BLOB,
		CHECK (private IS NULL OR protection IN ('dek', 'password'))
	)`,
	`CREATE INDEX keys_fingerprint ON keys (fingerprint)`,
	`CREATE TABLE templates (
		item INTEGER PRIMARY KEY REFERENCES items (id) ON DELETE CASCADE,
		data TEXT NOT NULL
	)`,
	`CREATE TABLE requests (
		item            INTEGER PRIMARY KEY REFERENCES items (id) ON DELETE CASCADE,
		der             BLOB NOT NULL,
		fingerprint     BLOB NOT NULL,
		subject         BLOB NOT NULL,
		key_fingerprint BLOB NOT NULL,
		key             INTEGER REFERENCES keys (item) ON DELETE SET NULL,
		signed          INTEGER NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX requests_fingerprint ON requests (fingerprint)`,
	`CREATE INDEX requests_key_fingerprint ON requests (key_fingerprint)`,
	`CREATE TABLE certs (
		item            INTEGER PRIMARY KEY REFERENCES items (id) ON DELETE CASCADE,
		der             BLOB NOT NULL,
		fingerprint     BLOB NOT NULL,
		subject         BLOB NOT NULL,
		issuer_name     BLOB NOT NULL,
		key_fingerprint BLOB NOT NULL,
		serial          TEXT NOT NULL,
		issuer          INTEGER REFERENCES certs (item) ON DELETE SET NULL,
		key             INTEGER REFERENCES keys (item) ON DELETE SET NULL,
		ca              INTEGER NOT NULL DEFAULT 0,
		not_before      TEXT NOT NULL,
		not_after       TEXT NOT NULL,
		connector       INTEGER REFERENCES connectors (id) ON DELETE SET NULL
	)`,
	`CREATE INDEX certs_fingerprint ON certs (fingerprint)`,
	`CREATE INDEX certs_subject ON certs (subject)`,
	`CREATE INDEX certs_issuer_name ON certs (issuer_name)`,
	`CREATE INDEX certs_key_fingerprint ON certs (key_fingerprint)`,
	certsIssuerDDL,
	`CREATE INDEX certs_issuer_serial ON certs (issuer_name, serial)`,
	`CREATE TABLE authorities (
		cert       INTEGER PRIMARY KEY REFERENCES certs (item) ON DELETE CASCADE,
		uuid       TEXT NOT NULL CHECK (length(uuid) = 36 AND uuid = lower(uuid)),
		template   INTEGER REFERENCES templates (item) ON DELETE SET NULL,
		crl_number INTEGER NOT NULL DEFAULT 0,
		crl_days   INTEGER NOT NULL DEFAULT 30,
		crl_next   TEXT,
		dn_policy  TEXT NOT NULL DEFAULT '',
		ocsp       TEXT NOT NULL DEFAULT 'unknown' CHECK (ocsp IN ('unknown', 'revoked', 'unauthorized', 'off'))
	)`,
	`CREATE INDEX authorities_uuid ON authorities (uuid)`,
	`CREATE TABLE crls (
		item        INTEGER PRIMARY KEY REFERENCES items (id) ON DELETE CASCADE,
		der         BLOB NOT NULL,
		fingerprint BLOB NOT NULL,
		issuer_name BLOB NOT NULL,
		issuer      INTEGER REFERENCES certs (item) ON DELETE SET NULL,
		number      INTEGER NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX crls_fingerprint ON crls (fingerprint)`,
	`CREATE INDEX crls_issuer_name ON crls (issuer_name)`,
	`CREATE TABLE revocations (
		ca         INTEGER NOT NULL REFERENCES certs (item) ON DELETE CASCADE,
		serial     TEXT NOT NULL,
		date       TEXT NOT NULL,
		invalidity TEXT,
		reason     INTEGER NOT NULL DEFAULT 0,
		crl_number INTEGER,
		expires    TEXT,
		PRIMARY KEY (ca, serial)
	) WITHOUT ROWID`,
	`CREATE TABLE pgp (
		key         INTEGER PRIMARY KEY REFERENCES keys (item) ON DELETE CASCADE,
		fingerprint TEXT NOT NULL,
		cert        BLOB NOT NULL
	)`,
	// One row per way to unlock the database: each wraps the data key
	// (package vault). At most one backup code.
	unlockMethodsDDL("unlock_methods"),
	unlockMethodsOneBackup,
	unlockMethodsOneBackground,
	// A method's UUID is bound into its wrapped data key.
	unlockMethodsUUIDFixed,
	connectorsDDL("connectors"),
	// An item's UUID never changes.
	`CREATE TRIGGER items_uuid_fixed BEFORE UPDATE OF uuid ON items BEGIN SELECT RAISE(ABORT, 'an item''s uuid never changes'); END`,
}

// Create writes the schema, the given settings and the first unlock
// methods into an empty database in one transaction, with every statement
// inside fn (the importer's) in the same transaction when fn is not nil.
func Create(ctx context.Context, db *sql.DB, settings map[string]string, methods []UnlockMethod, fn func(*Tx) error) error {
	sqlTx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer sqlTx.Rollback()
	for _, stmt := range slices.Concat(ddl, audit.DDL, acmeDDL, acmeAuthzDDL, []string{ocspDDL, ocspIndexDDL}, indexDDL, acmeProfilesDDL, acmeRenewalDDL, acmeDNSDDL, bindingsDDL, blockedDDL) {
		if _, err := sqlTx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("db: create: %w", err)
		}
	}
	if _, err := sqlTx.ExecContext(ctx, fmt.Sprintf("PRAGMA application_id = %d", ApplicationID)); err != nil {
		return err
	}
	if _, err := sqlTx.ExecContext(ctx, "INSERT INTO settings (key, value) VALUES ('schema', ?)", strconv.Itoa(Schema)); err != nil {
		return err
	}
	for k, v := range settings {
		if _, err := sqlTx.ExecContext(ctx, "INSERT INTO settings (key, value) VALUES (?, ?)", k, v); err != nil {
			return err
		}
	}
	for _, m := range methods {
		if err := insertUnlockMethod(ctx, sqlTx, &m); err != nil {
			return err
		}
	}
	if fn == nil {
		return sqlTx.Commit()
	}
	// Imported rows keep their IDs; links may point forward until the end.
	if _, err := sqlTx.ExecContext(ctx, "PRAGMA defer_foreign_keys = ON"); err != nil {
		return err
	}
	return commitWrite(ctx, &Tx{Tx: sqlTx}, func(t *Tx) error {
		if err := fn(t); err != nil {
			return err
		}
		if _, err := t.blockRevoked(ctx, 0, ""); err != nil {
			return err
		}
		return t.fillRevocationExpiry(ctx)
	})
}

// certExpirySQL is the latest expiry of the certificates (live or in the
// trash) that revocation r refers to: same serial, issued under the name
// of the revoking CA.
const certExpirySQL = `(SELECT MAX(c.not_after) FROM certs c WHERE c.serial = r.serial
	AND c.issuer_name = (SELECT ca.subject FROM certs ca WHERE ca.item = r.ca))`

// fillRevocationExpiry records the certificate expiry on revocations that
// have none and whose certificate is in the database.
func (t *Tx) fillRevocationExpiry(ctx context.Context) error {
	_, err := t.ExecContext(ctx, `UPDATE revocations AS r SET expires = `+certExpirySQL+` WHERE r.expires IS NULL`)
	return err
}

// connectorsDDL creates the connectors table under name: endpoints such as
// EST or ACME that issue certificates from a CA of the database without anyone
// logged in. config holds the type's settings as JSON; label names the
// connector's URL path and is unique.
func connectorsDDL(name string) string {
	return `CREATE TABLE ` + name + ` (
		id        INTEGER PRIMARY KEY AUTOINCREMENT,
		uuid      TEXT NOT NULL UNIQUE CHECK (length(uuid) = 36 AND uuid = lower(uuid)),
		type      TEXT NOT NULL CHECK (type IN ('est', 'acme')),
		name      TEXT NOT NULL,
		label     TEXT NOT NULL UNIQUE,
		ca        INTEGER REFERENCES items (id) ON DELETE SET NULL,
		enabled   INTEGER NOT NULL DEFAULT 1,
		config    TEXT NOT NULL DEFAULT '{}',
		created   TEXT NOT NULL,
		modified  TEXT NOT NULL,
		last_used TEXT
	)`
}

// migrateConnectors upgrades schema 1 to 2: the connectors table and the
// issuing connector of a certificate.
func migrateConnectors(ctx context.Context, t *Tx) error {
	for _, stmt := range []string{
		connectorsDDL("connectors"),
		`ALTER TABLE certs ADD COLUMN connector INTEGER REFERENCES connectors (id) ON DELETE SET NULL`,
	} {
		if _, err := t.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

// rebuildConnectors recreates the connectors table with the current CHECK
// constraints, which SQLite cannot change in place; the rows keep their
// IDs and UUIDs. A schema step that adds a connector type runs it.
//
// Dropping the old table deletes its rows, so with foreign keys on, ON
// DELETE SET NULL clears certs.connector. Turning foreign keys off has no
// effect inside a transaction, so the links are saved and restored.
//
// The ACME tables hang off the connectors with ON DELETE CASCADE: dropping
// the table would delete every account and order. Once they exist this
// refuses to run; a later connector type needs another way.
func rebuildConnectors(ctx context.Context, t *Tx) error {
	var n int
	if err := t.QueryRowContext(ctx, "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='acme_accounts'").Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return errors.New("db: rebuilding the connectors table would delete the ACME accounts")
	}
	const cols = "id, uuid, type, name, label, ca, enabled, config, created, modified, last_used"
	for _, stmt := range []string{
		`CREATE TABLE connector_links AS SELECT item, connector FROM certs WHERE connector IS NOT NULL`,
		connectorsDDL("connectors_new"),
		`INSERT INTO connectors_new (` + cols + `) SELECT ` + cols + ` FROM connectors`,
		`DROP TABLE connectors`,
		`ALTER TABLE connectors_new RENAME TO connectors`,
		`UPDATE certs SET connector = l.connector FROM connector_links l WHERE l.item = certs.item`,
		`DROP TABLE connector_links`,
	} {
		if _, err := t.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

// unlockMethodsDDL creates the unlock methods table under name. Security
// keys, passkeys and server passkeys carry a WebAuthn credential and the
// salt their PRF is evaluated over; passwords and the backup code do not.
func unlockMethodsDDL(name string) string {
	return `CREATE TABLE ` + name + ` (
		id            INTEGER PRIMARY KEY AUTOINCREMENT,
		uuid          TEXT NOT NULL UNIQUE CHECK (length(uuid) = 36 AND uuid = lower(uuid)),
		type          TEXT NOT NULL CHECK (type IN ('password', 'security_key', 'passkey', 'server_passkey', 'backup_code', 'background')),
		label         TEXT NOT NULL,
		created       TEXT NOT NULL,
		last_used     TEXT,
		kdf           TEXT NOT NULL,
		wrapped       BLOB NOT NULL,
		credential_id BLOB UNIQUE,
		public_key    BLOB,
		sign_count    INTEGER NOT NULL DEFAULT 0,
		prf_salt      BLOB,
		transports    TEXT NOT NULL DEFAULT '',
		aaguid        BLOB,
		flags         INTEGER NOT NULL DEFAULT 0,
		CHECK ((type IN ('security_key', 'passkey', 'server_passkey')) = (credential_id IS NOT NULL AND public_key IS NOT NULL AND prf_salt IS NOT NULL))
	)`
}

const (
	unlockMethodsOneBackup     = `CREATE UNIQUE INDEX unlock_methods_one_backup ON unlock_methods (type) WHERE type = 'backup_code'`
	unlockMethodsOneBackground = `CREATE UNIQUE INDEX unlock_methods_one_background ON unlock_methods (type) WHERE type = 'background'`
	unlockMethodsUUIDFixed     = `CREATE TRIGGER unlock_methods_uuid_fixed BEFORE UPDATE OF uuid ON unlock_methods BEGIN SELECT RAISE(ABORT, 'an unlock method''s uuid never changes'); END`
)

// migrateServerPasskey upgrades schema 2 to 3: the unlock methods table
// accepts the server_passkey type.
func migrateServerPasskey(ctx context.Context, t *Tx) error {
	return rebuildUnlockMethods(ctx, t)
}

// migrateBackground upgrades schema 3 to 4: the unlock methods table
// accepts the background type, at most once.
func migrateBackground(ctx context.Context, t *Tx) error {
	if err := rebuildUnlockMethods(ctx, t); err != nil {
		return err
	}
	_, err := t.ExecContext(ctx, unlockMethodsOneBackground)
	return err
}

// rebuildUnlockMethods recreates the unlock methods table with the current
// CHECK constraints, which SQLite cannot change in place, together with
// the index and trigger every schema since 1 has; the rows keep their IDs
// and UUIDs. Indexes added later are the caller's.
func rebuildUnlockMethods(ctx context.Context, t *Tx) error {
	for _, stmt := range []string{
		unlockMethodsDDL("unlock_methods_new"),
		`INSERT INTO unlock_methods_new (` + methodCols + `) SELECT ` + methodCols + ` FROM unlock_methods`,
		`DROP TABLE unlock_methods`,
		`ALTER TABLE unlock_methods_new RENAME TO unlock_methods`,
		unlockMethodsOneBackup,
		unlockMethodsUUIDFixed,
	} {
		if _, err := t.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

// acmeDDL creates the tables of the ACME connectors. They belong to a
// connector and go with it; a certificate outlives its order. They are not
// part of the Snapshot. Schema 5 made these tables the same.
var acmeDDL = []string{
	// An external account binding key registers one account. Its MAC key is
	// sealed like a private key and erased when it is used.
	`CREATE TABLE acme_eab_keys (
		id        INTEGER PRIMARY KEY AUTOINCREMENT,
		uuid      TEXT NOT NULL UNIQUE CHECK (length(uuid) = 36 AND uuid = lower(uuid)),
		connector INTEGER NOT NULL REFERENCES connectors (id) ON DELETE CASCADE,
		name      TEXT NOT NULL,
		secret    BLOB,
		created   TEXT NOT NULL,
		used      TEXT,
		CHECK ((secret IS NULL) = (used IS NOT NULL))
	)`,
	`CREATE INDEX acme_eab_keys_connector ON acme_eab_keys (connector)`,
	`CREATE TABLE acme_accounts (
		id         INTEGER PRIMARY KEY AUTOINCREMENT,
		uuid       TEXT NOT NULL UNIQUE CHECK (length(uuid) = 36 AND uuid = lower(uuid)),
		connector  INTEGER NOT NULL REFERENCES connectors (id) ON DELETE CASCADE,
		status     TEXT NOT NULL CHECK (status IN ('valid', 'disabled', 'deactivated')),
		contacts   TEXT NOT NULL DEFAULT '[]',
		jwk        TEXT NOT NULL,
		thumbprint TEXT NOT NULL,
		terms      INTEGER NOT NULL DEFAULT 0,
		client     TEXT NOT NULL DEFAULT '',
		eab_key    INTEGER UNIQUE REFERENCES acme_eab_keys (id) ON DELETE SET NULL,
		binding    TEXT NOT NULL DEFAULT '',
		created    TEXT NOT NULL,
		last_used  TEXT,
		UNIQUE (connector, thumbprint)
	)`,
	`CREATE TABLE acme_orders (
		id        INTEGER PRIMARY KEY AUTOINCREMENT,
		uuid      TEXT NOT NULL UNIQUE CHECK (length(uuid) = 36 AND uuid = lower(uuid)),
		connector INTEGER NOT NULL REFERENCES connectors (id) ON DELETE CASCADE,
		account   INTEGER NOT NULL REFERENCES acme_accounts (id) ON DELETE CASCADE,
		status    TEXT NOT NULL CHECK (status IN ('pending', 'ready', 'valid', 'invalid')),
		names     TEXT NOT NULL,
		created   TEXT NOT NULL,
		expires   TEXT NOT NULL,
		finished  TEXT,
		error     TEXT NOT NULL DEFAULT '',
		cert      INTEGER REFERENCES items (id) ON DELETE SET NULL,
		serial    TEXT NOT NULL DEFAULT '',
		CHECK ((status IN ('valid', 'invalid')) = (finished IS NOT NULL))
	)`,
	`CREATE INDEX acme_orders_connector ON acme_orders (connector, status)`,
	`CREATE INDEX acme_orders_account ON acme_orders (account, status)`,
	`CREATE INDEX acme_orders_cert ON acme_orders (cert)`,
}

// acmeAuthzDDL creates the tables of what clients prove. An authorization
// belongs to an order, or to an account that proves a name in advance; the
// orders that use such a proof are in acme_order_proofs. A challenge that
// is checked has the start of its round of tries, NULL between two rounds.
var acmeAuthzDDL = []string{
	`CREATE TABLE acme_authorizations (
		id        INTEGER PRIMARY KEY AUTOINCREMENT,
		uuid      TEXT NOT NULL UNIQUE CHECK (length(uuid) = 36 AND uuid = lower(uuid)),
		order_id  INTEGER REFERENCES acme_orders (id) ON DELETE CASCADE,
		account   INTEGER REFERENCES acme_accounts (id) ON DELETE CASCADE,
		type      TEXT NOT NULL CHECK (type IN ('dns', 'ip')),
		value     TEXT NOT NULL,
		wildcard  INTEGER NOT NULL DEFAULT 0,
		status    TEXT NOT NULL CHECK (status IN ('pending', 'valid', 'invalid', 'deactivated', 'expired')),
		expires   TEXT NOT NULL,
		validated TEXT,
		method    TEXT NOT NULL DEFAULT '',
		CHECK ((order_id IS NULL) <> (account IS NULL))
	)`,
	`CREATE INDEX acme_authorizations_order ON acme_authorizations (order_id)`,
	`CREATE INDEX acme_authorizations_account ON acme_authorizations (account) WHERE account IS NOT NULL`,
	`CREATE TABLE acme_order_proofs (
		order_id      INTEGER NOT NULL REFERENCES acme_orders (id) ON DELETE CASCADE,
		authorization INTEGER NOT NULL REFERENCES acme_authorizations (id) ON DELETE CASCADE,
		PRIMARY KEY (order_id, authorization)
	) WITHOUT ROWID`,
	`CREATE INDEX acme_order_proofs_authorization ON acme_order_proofs (authorization)`,
	`CREATE TABLE acme_challenges (
		id            INTEGER PRIMARY KEY AUTOINCREMENT,
		uuid          TEXT NOT NULL UNIQUE CHECK (length(uuid) = 36 AND uuid = lower(uuid)),
		authorization INTEGER NOT NULL REFERENCES acme_authorizations (id) ON DELETE CASCADE,
		type          TEXT NOT NULL,
		token         TEXT NOT NULL,
		status        TEXT NOT NULL CHECK (status IN ('pending', 'processing', 'valid', 'invalid')),
		error         TEXT NOT NULL DEFAULT '',
		started       TEXT,
		round         TEXT,
		next_try      TEXT,
		validated     TEXT,
		tries         TEXT NOT NULL DEFAULT '[]'
	)`,
	`CREATE INDEX acme_challenges_authorization ON acme_challenges (authorization)`,
	`CREATE INDEX acme_challenges_processing ON acme_challenges (next_try) WHERE status = 'processing'`,
}

// acmeAuthzDDL5 is acmeAuthzDDL as of schema 5.
var acmeAuthzDDL5 = []string{
	`CREATE TABLE acme_authorizations (
		id        INTEGER PRIMARY KEY AUTOINCREMENT,
		uuid      TEXT NOT NULL UNIQUE CHECK (length(uuid) = 36 AND uuid = lower(uuid)),
		order_id  INTEGER NOT NULL REFERENCES acme_orders (id) ON DELETE CASCADE,
		type      TEXT NOT NULL CHECK (type IN ('dns', 'ip')),
		value     TEXT NOT NULL,
		wildcard  INTEGER NOT NULL DEFAULT 0,
		status    TEXT NOT NULL CHECK (status IN ('pending', 'valid', 'invalid', 'deactivated', 'expired')),
		expires   TEXT NOT NULL,
		validated TEXT,
		method    TEXT NOT NULL DEFAULT ''
	)`,
	`CREATE INDEX acme_authorizations_order ON acme_authorizations (order_id)`,
	`CREATE TABLE acme_challenges (
		id            INTEGER PRIMARY KEY AUTOINCREMENT,
		uuid          TEXT NOT NULL UNIQUE CHECK (length(uuid) = 36 AND uuid = lower(uuid)),
		authorization INTEGER NOT NULL REFERENCES acme_authorizations (id) ON DELETE CASCADE,
		type          TEXT NOT NULL,
		token         TEXT NOT NULL,
		status        TEXT NOT NULL CHECK (status IN ('pending', 'processing', 'valid', 'invalid')),
		error         TEXT NOT NULL DEFAULT '',
		started       TEXT,
		next_try      TEXT,
		validated     TEXT,
		tries         TEXT NOT NULL DEFAULT '[]'
	)`,
	`CREATE INDEX acme_challenges_authorization ON acme_challenges (authorization)`,
	`CREATE INDEX acme_challenges_processing ON acme_challenges (next_try) WHERE status = 'processing'`,
}

// migrateACME upgrades schema 4 to 5: the ACME connector type and its
// tables.
func migrateACME(ctx context.Context, t *Tx) error {
	if err := rebuildConnectors(ctx, t); err != nil {
		return err
	}
	for _, stmt := range slices.Concat(acmeDDL, acmeAuthzDDL5) {
		if _, err := t.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

// migrateProofs upgrades schema 5 to 6: authorizations that belong to an
// account, and rounds of checks. SQLite cannot make order_id optional in
// place, so both tables are made anew from copies; without the challenges,
// nothing refers to the authorizations while they are dropped.
func migrateProofs(ctx context.Context, t *Tx) error {
	const authz = "id, uuid, order_id, type, value, wildcard, status, expires, validated, method"
	const chall = "id, uuid, authorization, type, token, status, error, started, next_try, validated, tries"
	for _, stmt := range slices.Concat([]string{
		`CREATE TABLE acme_authorizations_5 AS SELECT * FROM acme_authorizations`,
		`CREATE TABLE acme_challenges_5 AS SELECT * FROM acme_challenges`,
		`DROP TABLE acme_challenges`,
		`DROP TABLE acme_authorizations`,
	}, acmeAuthzDDL, []string{
		`INSERT INTO acme_authorizations (` + authz + `) SELECT ` + authz + ` FROM acme_authorizations_5 ORDER BY id`,
		`INSERT INTO acme_challenges (` + chall + `) SELECT ` + chall + ` FROM acme_challenges_5 ORDER BY id`,
		`DROP TABLE acme_challenges_5`,
		`DROP TABLE acme_authorizations_5`,
	}) {
		if _, err := t.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

// certsIssuerDDL finds a CA's certificates, and among them a serial number.
const certsIssuerDDL = `CREATE INDEX certs_issuer ON certs (issuer, serial)`

// indexDDL creates the indexes that keep what happens often from reading
// whole tables: stamping the items of a write, purging items (whatever
// uses a key loses the link), cleaning up a connector's expired
// certificates and ending the ACME orders whose time is up.
var indexDDL = []string{
	`CREATE INDEX items_stamp ON items (stamp)`,
	`CREATE INDEX certs_key ON certs (key)`,
	`CREATE INDEX requests_key ON requests (key)`,
	`CREATE INDEX certs_connector ON certs (connector, not_after)`,
	`CREATE INDEX acme_orders_open ON acme_orders (expires) WHERE status IN ('pending', 'ready')`,
}

// migrateIndexes upgrades schema 8 to 9: the indexes of indexDDL, and the
// serial number in certs_issuer.
func migrateIndexes(ctx context.Context, t *Tx) error {
	for _, stmt := range slices.Concat([]string{`DROP INDEX certs_issuer`, certsIssuerDDL}, indexDDL) {
		if _, err := t.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

// acmeProfilesDDL creates the profiles of the ACME connectors: the CA and the
// lifetime of the certificates a client gets with each. An ACME connector
// has at least one, and exactly one default; its own ca is not used. An
// order keeps the name, CA and lifetime of its profile as they were when it
// was made. valid_n and valid_unit are a tmpl.Validity.
var acmeProfilesDDL = []string{
	`CREATE TABLE acme_profiles (
		connector  INTEGER NOT NULL REFERENCES connectors (id) ON DELETE CASCADE,
		position   INTEGER NOT NULL,
		name       TEXT NOT NULL COLLATE NOCASE,
		is_default INTEGER NOT NULL DEFAULT 0,
		ca         INTEGER REFERENCES items (id) ON DELETE SET NULL,
		valid_n    INTEGER NOT NULL CHECK (valid_n > 0),
		valid_unit INTEGER NOT NULL CHECK (valid_unit BETWEEN 0 AND 3),
		PRIMARY KEY (connector, position),
		UNIQUE (connector, name)
	) WITHOUT ROWID`,
	`CREATE UNIQUE INDEX acme_profiles_default ON acme_profiles (connector) WHERE is_default`,
	`CREATE INDEX acme_profiles_ca ON acme_profiles (ca)`,
	`ALTER TABLE acme_orders ADD COLUMN profile TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE acme_orders ADD COLUMN ca INTEGER REFERENCES items (id) ON DELETE SET NULL`,
	`ALTER TABLE acme_orders ADD COLUMN valid_n INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE acme_orders ADD COLUMN valid_unit INTEGER NOT NULL DEFAULT 0`,
	`CREATE INDEX acme_orders_ca ON acme_orders (ca)`,
}

// migrateProfiles upgrades schema 9 to 10: every ACME connector gets the
// profile "default" with its CA and lifetime, which its orders keep. No
// expiry becomes 100 years, which end with the CA; the lifetime left in the
// settings, which is not used any more, is that of new connectors.
func migrateProfiles(ctx context.Context, t *Tx) error {
	const setting = `(CASE WHEN json_valid(config) THEN json_extract(config, '$.profile.Validity.%s') END)`
	n, unit, forever := fmt.Sprintf(setting, "N"), fmt.Sprintf(setting, "Unit"), fmt.Sprintf(setting, "NoExpiry")
	for _, stmt := range slices.Concat(acmeProfilesDDL, []string{
		`INSERT INTO acme_profiles (connector, position, name, is_default, ca, valid_n, valid_unit)
			SELECT id, 0, 'default', 1, ca,
				CASE WHEN ` + forever + ` THEN 100 WHEN ` + n + ` > 0 THEN ` + n + ` ELSE 90 END,
				CASE WHEN ` + forever + ` THEN 2 WHEN ` + n + ` > 0 AND ` + unit + ` BETWEEN 0 AND 3 THEN ` + unit + ` ELSE 0 END
			FROM connectors WHERE type='acme'`,
		`UPDATE acme_orders SET profile='default'`,
		`UPDATE acme_orders SET (ca, valid_n, valid_unit) =
			(SELECT p.ca, p.valid_n, p.valid_unit FROM acme_profiles p WHERE p.connector = acme_orders.connector)
			WHERE status IN ('pending', 'ready')`,
		`UPDATE connectors SET ca=NULL, config=CASE WHEN json_valid(config) THEN
				json_set(config, '$.profile.Validity', json('{"N":90,"Unit":0,"Midnight":false,"NoExpiry":false}')) ELSE config END
			WHERE type='acme'`,
	}) {
		if _, err := t.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

// acmeRenewalDDL adds what clients are told about renewing (RFC 9773): the
// share of its lifetime after which a profile's certificates are renewed,
// in percent, 0 for the default. An order has whether its client asked for
// the profile by name (else it follows the default), the certificate it
// replaces (its ID of RFC 9773, 4.1), and since when and why its own
// certificate should be renewed early (see RenewRemoved and so on).
var acmeRenewalDDL = []string{
	`ALTER TABLE acme_profiles ADD COLUMN renew_percent INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE acme_orders ADD COLUMN asked INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE acme_orders ADD COLUMN replaces TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE acme_orders ADD COLUMN renew_from TEXT`,
	`ALTER TABLE acme_orders ADD COLUMN renew_reason TEXT NOT NULL DEFAULT ''`,
	`CREATE INDEX acme_orders_replaces ON acme_orders (connector, replaces) WHERE replaces <> ''`,
}

// migrateRenewals upgrades schema 10 to 11. Orders with another profile than
// the default must have asked for it.
func migrateRenewals(ctx context.Context, t *Tx) error {
	for _, stmt := range slices.Concat(acmeRenewalDDL, []string{
		`UPDATE acme_orders SET asked=1 WHERE profile <> '' AND NOT EXISTS (SELECT 1 FROM acme_profiles p
			WHERE p.connector = acme_orders.connector AND p.is_default AND p.name = acme_orders.profile)`,
	}) {
		if _, err := t.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

// acmeDNSDDL adds what DNS decides: the last check of the CAA records of an
// order's names (an ACMETry), and for a dns-persist-01 challenge the address
// of its account, as the client knows it, and the domain above the name
// whose record the client chose.
var acmeDNSDDL = []string{
	`ALTER TABLE acme_orders ADD COLUMN caa TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE acme_challenges ADD COLUMN account_url TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE acme_challenges ADD COLUMN ancestor TEXT NOT NULL DEFAULT ''`,
}

// migrateDNS upgrades schema 11 to 12.
func migrateDNS(ctx context.Context, t *Tx) error {
	for _, stmt := range acmeDNSDDL {
		if _, err := t.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

// A migration step upgrades a database by one schema version, inside the
// transaction Migrate runs it in.
type step func(ctx context.Context, t *Tx) error

// steps upgrade schema MinMigratable+i to MinMigratable+i+1. Append a
// step for every schema change (and raise Schema to match); a reset before
// the first release empties the list again.
var steps = []step{migrateConnectors, migrateServerPasskey, migrateBackground, migrateACME, migrateProofs, migrateAudit, migrateOCSP, migrateIndexes, migrateProfiles, migrateRenewals, migrateDNS, migrateKeys}

// MinMigratable is the oldest OpenKCA schema Migrate upgrades.
const MinMigratable = 1

// Migrate upgrades an OpenKCA database of an older schema to Schema, running
// every step in one transaction. It reports whether anything changed;
// before it changes anything, backup is called.
func Migrate(ctx context.Context, db *sql.DB, backup func() error) (bool, error) {
	return migrate(ctx, db, backup, steps, Schema)
}

func migrate(ctx context.Context, db *sql.DB, backup func() error, steps []step, target int) (bool, error) {
	if MinMigratable+len(steps) != target {
		return false, fmt.Errorf("db: %d migration steps do not lead from schema %d to %d", len(steps), MinMigratable, target)
	}
	s, own, err := ReadSchema(ctx, db)
	if err != nil {
		return false, err
	}
	if !own {
		return false, errors.New("db: not an OpenKCA database")
	}
	switch {
	case s == target:
		return false, nil
	case s < MinMigratable || s > target:
		return false, fmt.Errorf("db: schema %d cannot be migrated", s)
	}
	if err := backup(); err != nil {
		return false, fmt.Errorf("db: backup before migration: %w", err)
	}
	sqlTx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer sqlTx.Rollback()
	tx := &Tx{Tx: sqlTx}
	for v := s; v < target; v++ {
		if err := steps[v-MinMigratable](ctx, tx); err != nil {
			return false, fmt.Errorf("db: migrate schema %d to %d: %w", v, v+1, err)
		}
	}
	if _, err := sqlTx.ExecContext(ctx, "UPDATE settings SET value=? WHERE key='schema'", strconv.Itoa(target)); err != nil {
		return false, err
	}
	return true, sqlTx.Commit()
}

// ReadSchema returns the "schema" setting and whether the file carries
// OpenKCA's application ID.
func ReadSchema(ctx context.Context, db *sql.DB) (schema int, own bool, err error) {
	var app int64
	if err := db.QueryRowContext(ctx, "PRAGMA application_id").Scan(&app); err != nil {
		return 0, false, err
	}
	if app != ApplicationID {
		return 0, false, nil
	}
	var v string
	if err := db.QueryRowContext(ctx, "SELECT value FROM settings WHERE key='schema'").Scan(&v); err != nil {
		return 0, true, err
	}
	s, err := strconv.Atoi(v)
	if err != nil {
		return 0, true, fmt.Errorf("db: invalid schema %q", v)
	}
	return s, true, nil
}
