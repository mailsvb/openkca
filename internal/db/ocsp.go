package db

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// What a CA's OCSP responder does with a serial number it does not know,
// or OCSPOff for no OCSP at all (Authority.OCSP).
const (
	OCSPUnknown      = "unknown"      // answers "unknown"
	OCSPRevoked      = "revoked"      // answers "revoked", as RFC 6960 2.2 allows for certificates never issued
	OCSPUnauthorized = "unauthorized" // refuses to answer
	OCSPOff          = "off"
)

// OCSPModes are the values of Authority.OCSP, in the order they are offered.
var OCSPModes = []string{OCSPUnknown, OCSPRevoked, OCSPUnauthorized, OCSPOff}

// ocspDDL creates the table of the OCSP responders: a certificate and key
// per CA that sign its OCSP responses in place of the CA's own key. They
// are not items: OpenKCA makes and replaces them on its own.
const ocspDDL = `CREATE TABLE ocsp_responders (
		id         INTEGER PRIMARY KEY AUTOINCREMENT,
		ca         INTEGER NOT NULL REFERENCES certs (item) ON DELETE CASCADE,
		cert       BLOB NOT NULL,
		spki       BLOB NOT NULL,
		private    BLOB NOT NULL,
		not_before TEXT NOT NULL,
		not_after  TEXT NOT NULL
	)`

const ocspIndexDDL = `CREATE INDEX ocsp_responders_ca ON ocsp_responders (ca)`

// migrateOCSP upgrades schema 7 to 8: the OCSP responders and a CA's OCSP
// setting.
func migrateOCSP(ctx context.Context, t *Tx) error {
	for _, stmt := range []string{
		ocspDDL,
		ocspIndexDDL,
		`ALTER TABLE authorities ADD COLUMN ocsp TEXT NOT NULL DEFAULT 'unknown' CHECK (ocsp IN ('unknown', 'revoked', 'unauthorized', 'off'))`,
	} {
		if _, err := t.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

// OCSPResponder signs the OCSP responses of a CA.
type OCSPResponder struct {
	ID        int64
	CAID      int64
	Cert      []byte // DER, issued by the CA
	SPKI      []byte
	Private   []byte // sealed with the data key; only from OCSPResponders
	NotBefore time.Time
	NotAfter  time.Time
}

func ocspResponders(ctx context.Context, q querier, private string) ([]OCSPResponder, error) {
	rows, err := q.QueryContext(ctx, "SELECT id, ca, cert, spki, "+private+", not_before, not_after FROM ocsp_responders ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OCSPResponder
	for rows.Next() {
		var r OCSPResponder
		var from, to sql.NullString
		if err := rows.Scan(&r.ID, &r.CAID, &r.Cert, &r.SPKI, &r.Private, &from, &to); err != nil {
			return nil, err
		}
		r.NotBefore, r.NotAfter = parseTime(from), parseTime(to)
		out = append(out, r)
	}
	return out, rows.Err()
}

// OCSPResponders returns every responder with its sealed key.
func (d *DB) OCSPResponders(ctx context.Context) ([]OCSPResponder, error) {
	return ocspResponders(ctx, d.SQL, "private")
}

// OCSPResponders is DB.OCSPResponders inside the transaction.
func (t *Tx) OCSPResponders(ctx context.Context) ([]OCSPResponder, error) {
	return ocspResponders(ctx, t, "private")
}

// SetOCSPResponder stores a CA's new responder in place of the ones of
// the CAs in replaces (the CA itself, and others with its name and key).
func (t *Tx) SetOCSPResponder(ctx context.Context, r *OCSPResponder, replaces []int64) error {
	for _, ca := range append([]int64{r.CAID}, replaces...) {
		if _, err := t.ExecContext(ctx, "DELETE FROM ocsp_responders WHERE ca=?", ca); err != nil {
			return err
		}
	}
	res, err := t.ExecContext(ctx, "INSERT INTO ocsp_responders (ca, cert, spki, private, not_before, not_after) VALUES (?, ?, ?, ?, ?, ?)",
		r.CAID, r.Cert, r.SPKI, r.Private, fmtTime(r.NotBefore), fmtTime(r.NotAfter))
	if err != nil {
		return err
	}
	if r.ID, err = res.LastInsertId(); err != nil {
		return err
	}
	t.Touch(r.CAID)
	return nil
}

// ResealOCSPResponder replaces a responder's sealed key.
func (t *Tx) ResealOCSPResponder(ctx context.Context, id int64, private []byte) error {
	_, err := t.ExecContext(ctx, "UPDATE ocsp_responders SET private=? WHERE id=?", private, id)
	return err
}

// SetOCSPMode sets what a CA's responder does with unknown serial numbers
// (OCSPModes).
func (t *Tx) SetOCSPMode(ctx context.Context, caID int64, mode string) error {
	res, err := t.ExecContext(ctx, "UPDATE authorities SET ocsp=? WHERE cert=?", mode, caID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("item %d is not a CA", caID)
	}
	t.Touch(caID)
	return nil
}

// IssuedCert is a certificate as the OCSP responder sees it: live or in the
// trash.
type IssuedCert struct {
	ID       int64
	IssuerID int64 // 0 = unknown; may be in the trash
	CA       bool
	Subject  string // DER
	Issuer   string // the issuer's name, DER
	Key      string // fingerprint of the public key
	Serial   string
}

// IssuedCerts returns every certificate of the database, those in the
// trash too: they are issued all the same.
func (d *DB) IssuedCerts(ctx context.Context) ([]IssuedCert, error) {
	rows, err := d.SQL.QueryContext(ctx, "SELECT item, issuer, ca, subject, issuer_name, key_fingerprint, serial FROM certs")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IssuedCert
	for rows.Next() {
		var c IssuedCert
		var issuer sql.NullInt64
		var subject, name, key []byte
		if err := rows.Scan(&c.ID, &issuer, &c.CA, &subject, &name, &key, &c.Serial); err != nil {
			return nil, err
		}
		c.IssuerID, c.Subject, c.Issuer, c.Key = issuer.Int64, string(subject), string(name), string(key)
		out = append(out, c)
	}
	return out, rows.Err()
}

// CertDER returns a certificate, live or in the trash.
func (d *DB) CertDER(ctx context.Context, id int64) ([]byte, error) {
	var der []byte
	err := d.SQL.QueryRowContext(ctx, "SELECT der FROM certs WHERE item=?", id).Scan(&der)
	return der, err
}
