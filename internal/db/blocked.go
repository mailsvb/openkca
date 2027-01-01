package db

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/mailsvb/openkca/internal/pki"
)

// Why a key is blocked.
const (
	BlockedRevoked = "revoked" // a certificate with it was revoked as compromised
	BlockedManual  = "manual"  // the administrator asked for it
)

// BlockedKey is a public key that gets no more certificates.
type BlockedKey struct {
	ID      int64
	SPKI    []byte // DER SubjectPublicKeyInfo
	Reason  string
	Serial  string // of the certificate that was revoked, "" when blocked by hand
	Created time.Time
}

// blockedDDL creates the list of blocked keys. material identifies a key
// (see keyMaterial), fingerprint is that of its SPKI as certificates,
// requests and keys have it. The list does not refer to them, so that it
// outlives them.
var blockedDDL = []string{
	`CREATE TABLE blocked_keys (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		material    BLOB NOT NULL UNIQUE,
		fingerprint BLOB NOT NULL,
		spki        BLOB NOT NULL,
		reason      TEXT NOT NULL CHECK (reason IN ('revoked', 'manual')),
		serial      TEXT NOT NULL DEFAULT '',
		created     TEXT NOT NULL
	)`,
	`CREATE INDEX blocked_keys_fingerprint ON blocked_keys (fingerprint)`,
}

// compromised are the revocation reasons that say that somebody else may
// have the key: keyCompromise and CACompromise (RFC 5280, 5.3.1).
var compromised = []int{1, 2}

// Compromised reports whether a certificate revoked for reason leaves its
// key blocked.
func Compromised(reason int) bool { return slices.Contains(compromised, reason) }

// keyMaterial identifies a key whatever its SPKI calls the algorithm: an RSA
// key can be there as RSA and as RSA-PSS.
func keyMaterial(spki []byte) ([]byte, error) {
	var k struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	if rest, err := asn1.Unmarshal(spki, &k); err != nil || len(rest) > 0 {
		return nil, errors.New("db: not a public key")
	}
	h := sha256.Sum256(k.Key.Bytes)
	return h[:], nil
}

type rowQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func blockedKeys(ctx context.Context, q rowQuerier, where string, args ...any) ([]*BlockedKey, error) {
	rows, err := q.QueryContext(ctx, "SELECT id, spki, reason, serial, created FROM blocked_keys WHERE "+where+" ORDER BY id DESC", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*BlockedKey
	for rows.Next() {
		k := &BlockedKey{}
		var created sql.NullString
		if err := rows.Scan(&k.ID, &k.SPKI, &k.Reason, &k.Serial, &created); err != nil {
			return nil, err
		}
		k.Created = parseTime(created)
		out = append(out, k)
	}
	return out, rows.Err()
}

// BlockedKeys lists the blocked keys, newest first.
func (d *DB) BlockedKeys(ctx context.Context) ([]*BlockedKey, error) {
	return blockedKeys(ctx, d.SQL, "1=1")
}

// BlockedKeyByID returns a blocked key, nil without one.
func (d *DB) BlockedKeyByID(ctx context.Context, id int64) (*BlockedKey, error) {
	return first(blockedKeys(ctx, d.SQL, "id=?", id))
}

// BlockedKey returns the entry of a public key, nil when it is not blocked.
func (d *DB) BlockedKey(ctx context.Context, spki []byte) (*BlockedKey, error) {
	m, err := keyMaterial(spki)
	if err != nil {
		return nil, err
	}
	return first(blockedKeys(ctx, d.SQL, "material=?", m))
}

// KeyCert is a certificate for a key, live or in the trash.
type KeyCert struct {
	ID       int64
	Name     string
	Serial   string
	NotAfter time.Time
	Trashed  bool
	Revoked  bool
}

// KeyCerts lists the certificates for a public key, newest first.
func (d *DB) KeyCerts(ctx context.Context, spki []byte) ([]KeyCert, error) {
	rows, err := d.SQL.QueryContext(ctx, `SELECT c.item, i.name, c.serial, c.not_after, i.trashed IS NOT NULL,
		EXISTS (SELECT 1 FROM revocations r JOIN certs ca ON ca.item = r.ca WHERE r.serial = c.serial AND ca.subject = c.issuer_name)
		FROM certs c JOIN items i ON i.id = c.item WHERE c.key_fingerprint=? ORDER BY c.item DESC`, Fingerprint(spki))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []KeyCert
	for rows.Next() {
		var c KeyCert
		var notAfter sql.NullString
		if err := rows.Scan(&c.ID, &c.Name, &c.Serial, &notAfter, &c.Trashed, &c.Revoked); err != nil {
			return nil, err
		}
		c.NotAfter = parseTime(notAfter)
		out = append(out, c)
	}
	return out, rows.Err()
}

// BlockKey puts a public key on the list; false when it is there already.
// Serial is that of the certificate that was revoked, if any.
func (t *Tx) BlockKey(ctx context.Context, spki []byte, reason, serial string) (bool, error) {
	m, err := keyMaterial(spki)
	if err != nil {
		return false, err
	}
	res, err := t.ExecContext(ctx, `INSERT INTO blocked_keys (material, fingerprint, spki, reason, serial, created) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (material) DO NOTHING`, m, Fingerprint(spki), spki, reason, serial, fmtTime(time.Now()))
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, nil
	}
	return true, t.touchCertsWithKey(ctx, spki)
}

// UnblockKey takes a key off the list; false when it was not there.
func (t *Tx) UnblockKey(ctx context.Context, k *BlockedKey) (bool, error) {
	res, err := t.ExecContext(ctx, "DELETE FROM blocked_keys WHERE id=?", k.ID)
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, nil
	}
	return true, t.touchCertsWithKey(ctx, k.SPKI)
}

// touchCertsWithKey has the snapshot read again: a CA says whether its key
// is blocked.
func (t *Tx) touchCertsWithKey(ctx context.Context, spki []byte) error {
	rows, err := t.QueryContext(ctx, "SELECT item FROM certs WHERE key_fingerprint=?", Fingerprint(spki))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return err
		}
		t.Touch(id)
	}
	return rows.Err()
}

// blockRevoked blocks the keys of the certificates, live or in the trash,
// that are revoked as compromised: that of a CA with a serial number, or
// with ca 0 all of them. It returns the fingerprints of the keys it added.
func (t *Tx) blockRevoked(ctx context.Context, ca int64, serial string) ([]string, error) {
	rows, err := t.QueryContext(ctx, `SELECT c.der, c.serial FROM revocations r JOIN certs ca ON ca.item = r.ca
		JOIN certs c ON c.serial = r.serial AND c.issuer_name = ca.subject
		WHERE r.reason IN (1, 2) AND (?=0 OR r.ca=? AND r.serial=?) ORDER BY c.item`, ca, ca, serial)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type cert struct {
		der    []byte
		serial string
	}
	var certs []cert
	for rows.Next() {
		var c cert
		if err := rows.Scan(&c.der, &c.serial); err != nil {
			return nil, err
		}
		certs = append(certs, c)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	var out []string
	for _, c := range certs {
		x, err := pki.ParseCertificate(c.der)
		if err != nil {
			continue // it cannot be issued again either
		}
		ok, err := t.BlockKey(ctx, x.RawSubjectPublicKeyInfo, BlockedRevoked, c.serial)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, KeyText(x.RawSubjectPublicKeyInfo))
		}
	}
	return out, nil
}

// unblockRevoked takes the key of a certificate off the list when the
// revocation that put it there is gone, and no other one says that it is
// compromised. The caller has removed the revocation.
func (t *Tx) unblockRevoked(ctx context.Context, ca int64, serial string) error {
	l, err := blockedKeys(ctx, t, `reason='revoked' AND serial=? AND fingerprint IN (SELECT c.key_fingerprint FROM certs c
		WHERE c.serial=blocked_keys.serial AND c.issuer_name=(SELECT subject FROM certs WHERE item=?))
		AND NOT EXISTS (SELECT 1 FROM certs c JOIN revocations r ON r.serial=c.serial JOIN certs i ON i.item=r.ca
			WHERE c.key_fingerprint=blocked_keys.fingerprint AND i.subject=c.issuer_name AND r.reason IN (1, 2))`, serial, ca)
	if err != nil {
		return err
	}
	for _, k := range l {
		if _, err := t.UnblockKey(ctx, k); err != nil {
			return err
		}
		if err := t.Record(ctx, AuditEntry{Action: "key.unblock", Detail: fmt.Sprintf("%s, with the revocation of serial %s", KeyText(k.SPKI), serial),
			Data: map[string]any{"key": KeyText(k.SPKI), "serial": serial}}); err != nil {
			return err
		}
	}
	return nil
}

// recordBlocked writes an entry to the audit log for each key that
// blockRevoked added.
func (t *Tx) recordBlocked(ctx context.Context, serial string, keys []string) error {
	for _, k := range keys {
		if err := t.Record(ctx, AuditEntry{Action: "key.block", Detail: fmt.Sprintf("%s, with the revocation of serial %s", k, serial),
			Data: map[string]any{"key": k, "serial": serial}}); err != nil {
			return err
		}
	}
	return nil
}

// KeyText names a public key in the audit log: the SHA-256 fingerprint of
// its SPKI.
func KeyText(spki []byte) string { return fmt.Sprintf("SHA256:%x", Fingerprint(spki)) }

// SameKey reports whether two SPKIs are of one key.
func SameKey(a, b []byte) bool {
	x, err1 := keyMaterial(a)
	y, err2 := keyMaterial(b)
	return err1 == nil && err2 == nil && bytes.Equal(x, y)
}

// bindingsDDL adds what a binding key may say: until when it registers
// accounts, how many (0 = no limit), and which names (host name patterns and
// networks) and profiles they may use, none = all the connector allows.
// registered counts its accounts, and used is now when the last one it had
// took the secret with it, or it was revoked.
//
// An account's key moves from eab_key, which allows one account for a key
// and which SQLite cannot change in place, to binding_key. eab_key stays
// empty.
var bindingsDDL = []string{
	`ALTER TABLE acme_eab_keys ADD COLUMN expires TEXT`,
	`ALTER TABLE acme_eab_keys ADD COLUMN max_accounts INTEGER NOT NULL DEFAULT 1`,
	`ALTER TABLE acme_eab_keys ADD COLUMN registered INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE acme_eab_keys ADD COLUMN names TEXT NOT NULL DEFAULT '[]'`,
	`ALTER TABLE acme_eab_keys ADD COLUMN profiles TEXT NOT NULL DEFAULT '[]'`,
	`ALTER TABLE acme_eab_keys ADD COLUMN last_used TEXT`,
	`ALTER TABLE acme_eab_keys ADD COLUMN revoked TEXT`,
	`ALTER TABLE acme_accounts ADD COLUMN binding_key INTEGER REFERENCES acme_eab_keys (id) ON DELETE SET NULL`,
	`CREATE INDEX acme_accounts_binding_key ON acme_accounts (binding_key) WHERE binding_key IS NOT NULL`,
}

// migrateKeys upgrades schema 12 to 13: options of binding keys, and the
// blocked keys with those of the certificates revoked as compromised.
func migrateKeys(ctx context.Context, t *Tx) error {
	for _, stmt := range slices.Concat(bindingsDDL, blockedDDL, []string{
		`UPDATE acme_eab_keys SET registered=1, last_used=used WHERE used IS NOT NULL`,
		`UPDATE acme_accounts SET binding_key=eab_key, eab_key=NULL WHERE eab_key IS NOT NULL`,
	}) {
		if _, err := t.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	_, err := t.blockRevoked(ctx, 0, "")
	return err
}
