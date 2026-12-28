package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/mailsvb/openkca/internal/audit"
)

// Tx is a write transaction that bumps items.stamp on commit; the snapshot
// cache reloads when MAX(stamp) changes.
type Tx struct {
	*sql.Tx
	touched   []int64
	displaced []int64 // CAs whose authority ID a renewal took over

	db       *DB           // nil while a database is created or migrated
	auditKey []byte        // seals the audit entries, nil while locked
	rekeyed  bool          // auditKey becomes the database's with the commit
	events   []audit.Event // the entries written, for the sink after the commit
}

// Touch marks an item as changed in this transaction.
func (t *Tx) Touch(id int64) { t.touched = append(t.touched, id) }

// Write runs fn in a transaction. On success it sets stamp = MAX(stamp)+1 on
// every new item (stamp 0) and every touched item, then commits.
func (d *DB) Write(ctx context.Context, fn func(*Tx) error) error {
	sqlTx, err := d.SQL.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer sqlTx.Rollback()
	// The key is read inside the transaction: nobody else writes until it
	// ends, so an entry never gets the seal of a key replaced meanwhile.
	tx := &Tx{Tx: sqlTx, db: d, auditKey: d.auditKey()}
	if err := commitWrite(ctx, tx, fn); err != nil {
		return err
	}
	if d.OnAudit != nil {
		for _, e := range tx.events {
			d.OnAudit(e)
		}
	}
	return nil
}

func commitWrite(ctx context.Context, tx *Tx, fn func(*Tx) error) error {
	sqlTx := tx.Tx
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.settle(ctx); err != nil {
		return err
	}
	var stamp int64
	if err := sqlTx.QueryRowContext(ctx, "SELECT COALESCE(MAX(stamp), 0) + 1 FROM items").Scan(&stamp); err != nil {
		return err
	}
	if _, err := sqlTx.ExecContext(ctx, "UPDATE items SET stamp=? WHERE stamp=0", stamp); err != nil {
		return err
	}
	for _, id := range tx.touched {
		if _, err := sqlTx.ExecContext(ctx, "UPDATE items SET stamp=? WHERE id=?", stamp, id); err != nil {
			return err
		}
	}
	if !tx.rekeyed || tx.db == nil {
		return sqlTx.Commit()
	}
	// The next transaction begins as soon as this one is committed.
	old := tx.db.swapAuditKey(tx.auditKey)
	err := sqlTx.Commit()
	if err != nil {
		tx.db.swapAuditKey(old)
	}
	return err
}

// settle gives CAs whose authority ID a renewal took over and that are
// still live a new authority ID (a folder of their own), so that at most
// one live CA holds each authority ID. Those in the trash keep it.
func (t *Tx) settle(ctx context.Context) error {
	for _, id := range t.displaced {
		var live bool
		err := t.QueryRowContext(ctx, "SELECT trashed IS NULL FROM items WHERE id=?", id).Scan(&live)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && !live) {
			continue
		}
		if err != nil {
			return err
		}
		u, err := NewUUID()
		if err != nil {
			return err
		}
		if _, err := t.ExecContext(ctx, "UPDATE authorities SET uuid=? WHERE cert=?", u, id); err != nil {
			return err
		}
		t.Touch(id)
	}
	t.displaced = nil
	return nil
}

// Read runs fn in a transaction that is rolled back: a consistent view
// for lookups through Tx methods.
func (d *DB) Read(ctx context.Context, fn func(*Tx) error) error {
	sqlTx, err := d.SQL.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer sqlTx.Rollback()
	return fn(&Tx{Tx: sqlTx})
}

// UpdatePrivateKey replaces a stored private key blob and its protection.
func (t *Tx) UpdatePrivateKey(ctx context.Context, id int64, blob []byte, protection int) error {
	res, err := t.ExecContext(ctx, "UPDATE keys SET private=?, protection=? WHERE item=?", blob, protValue(protection), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("db: key %d not found", id)
	}
	t.Touch(id)
	return nil
}

// Setting returns one settings value ("" when absent) inside the
// transaction.
func (t *Tx) Setting(ctx context.Context, key string) (string, error) {
	return querySetting(ctx, t, key)
}

// SetSetting writes a settings value inside the transaction.
func (t *Tx) SetSetting(ctx context.Context, key, value string) error {
	_, err := t.ExecContext(ctx, "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value=excluded.value",
		key, value)
	return err
}

// DeleteSetting removes a settings value inside the transaction.
func (t *Tx) DeleteSetting(ctx context.Context, key string) error {
	_, err := t.ExecContext(ctx, "DELETE FROM settings WHERE key=?", key)
	return err
}
