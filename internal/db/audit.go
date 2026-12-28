package db

import (
	"context"
	"database/sql"
	"slices"

	"github.com/mailsvb/openkca/internal/audit"
)

// AuditEntry is one entry of the audit log.
type AuditEntry = audit.Event

// WithClient records who acts (the client address) for the audit log.
func WithClient(ctx context.Context, client string) context.Context {
	return audit.WithClient(ctx, client)
}

// SetAuditKey gives the database the key that seals its audit entries, once
// an unlocked keyring has opened it.
func (d *DB) SetAuditKey(key []byte) { d.swapAuditKey(slices.Clone(key)) }

func (d *DB) swapAuditKey(key []byte) (old []byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	old, d.key = d.key, key
	return old
}

func (d *DB) auditKey() []byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.key
}

// SetAuditKey seals the entries this transaction writes from now on with
// key, and once it is committed those of the later ones.
func (t *Tx) SetAuditKey(key []byte) { t.auditKey, t.rekeyed = slices.Clone(key), true }

// Audit appends an entry about something that succeeded to the audit log
// in the transaction: neither happens without the other.
func (t *Tx) Audit(ctx context.Context, action string, itemID int64, detail string) error {
	return t.Record(ctx, AuditEntry{Action: action, ItemID: itemID, Detail: detail})
}

// Record appends an entry to the audit log in the transaction. The item's
// UUID and name are copied into the entry, so it stays readable and can be
// matched to the item after the item has been purged.
func (t *Tx) Record(ctx context.Context, e AuditEntry) error {
	e.FromContext(ctx)
	if e.ItemID != 0 {
		t.QueryRowContext(ctx, "SELECT uuid, name FROM items WHERE id=?", e.ItemID).Scan(&e.ItemUUID, &e.ItemName)
	}
	if err := audit.Append(ctx, t, &e, t.auditKey); err != nil {
		return err
	}
	t.events = append(t.events, e)
	return nil
}

// Audit appends one entry in a transaction of its own.
func (d *DB) Audit(ctx context.Context, action string, itemID int64, detail string) error {
	return d.Record(ctx, AuditEntry{Action: action, ItemID: itemID, Detail: detail})
}

// Record appends one entry in a transaction of its own.
func (d *DB) Record(ctx context.Context, e AuditEntry) error {
	return d.Write(ctx, func(tx *Tx) error { return tx.Record(ctx, e) })
}

// AuditLog returns entries newest first: all of them (itemID 0) or those
// of one item, at most limit, older than the entry before (0 = newest).
func (d *DB) AuditLog(ctx context.Context, itemID int64, before int64, limit int) ([]AuditEntry, error) {
	return audit.List(ctx, d.SQL, audit.Filter{Item: itemID, Before: before, Limit: limit})
}

// VerifyAudit checks the audit log's chain and seals.
func (d *DB) VerifyAudit(ctx context.Context) (audit.Report, error) {
	return audit.Verify(ctx, d.SQL, d.auditKey())
}

// migrateAudit upgrades schema 6 to 7: the audit log gets the outcome, the
// actor, data for programs and the hash chain. The old entries are taken
// over as they were, the ones that recorded a failure marked as such.
func migrateAudit(ctx context.Context, t *Tx) error {
	for _, stmt := range []string{
		`DROP TRIGGER audit_no_update`,
		`DROP TRIGGER audit_no_delete`,
		`DROP INDEX audit_item`,
		`DROP INDEX audit_item_uuid`,
		`ALTER TABLE audit RENAME TO audit_6`,
	} {
		if _, err := t.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	for _, stmt := range audit.DDL {
		if _, err := t.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	const page = 1000
	type row struct {
		e  AuditEntry
		at string
	}
	read := func(after int64) ([]row, error) {
		rows, err := t.QueryContext(ctx, `SELECT id, at, action, item, item_uuid, item_name, detail, client
			FROM audit_6 WHERE id>? ORDER BY id LIMIT ?`, after, page)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []row
		for rows.Next() {
			var r row
			var item sql.NullInt64
			if err := rows.Scan(&r.e.ID, &r.at, &r.e.Action, &item, &r.e.ItemUUID, &r.e.ItemName, &r.e.Detail, &r.e.Client); err != nil {
				return nil, err
			}
			r.e.ItemID, r.e.Outcome = item.Int64, audit.Success
			switch r.e.Action {
			case "database.unlock_failed", "est.rejected", "crl.auto_failed":
				r.e.Outcome = audit.Failure
			}
			out = append(out, r)
		}
		return out, rows.Err()
	}
	var after int64
	var prev []byte
	for {
		rows, err := read(after)
		if err != nil {
			return err
		}
		for i := range rows {
			if err := audit.Adopt(ctx, t, &rows[i].e, rows[i].at, prev); err != nil {
				return err
			}
			after, prev = rows[i].e.ID, rows[i].e.Hash
		}
		if len(rows) < page {
			break
		}
	}
	_, err := t.ExecContext(ctx, `DROP TABLE audit_6`)
	return err
}
