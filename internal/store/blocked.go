package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
)

// BlockedKeyError refuses a certificate because its key, or that of the CA,
// is on the list of blocked keys.
type BlockedKeyError struct{ CA bool }

func (e *BlockedKeyError) Error() string {
	if e.CA {
		return "the CA's key is blocked as it may be compromised"
	}
	return "this key is blocked as it may be compromised: make a new key"
}

// RefuseBlocked refuses a public key that is blocked with a *BlockedKeyError.
func (h *Handle) RefuseBlocked(ctx context.Context, spki []byte) error {
	k, err := h.DB.BlockedKey(ctx, spki)
	if err == nil && k != nil {
		err = &BlockedKeyError{}
	}
	return err
}

// checkKeys refuses a certificate for spki signed by ca (nil when it is
// self-signed) when one of the keys is blocked. CRLs and OCSP answers need no
// check: a CA signs them also with a blocked key, so that clients learn
// what is revoked.
func (h *Handle) checkKeys(ctx context.Context, spki []byte, ca *db.Cert) error {
	if err := h.RefuseBlocked(ctx, spki); err != nil || ca == nil {
		return err
	}
	x, err := pki.ParseCertificate(ca.DER)
	if err != nil {
		return err
	}
	var blocked *BlockedKeyError
	if err := h.RefuseBlocked(ctx, x.RawSubjectPublicKeyInfo); errors.As(err, &blocked) {
		return &BlockedKeyError{CA: true}
	} else if err != nil {
		return err
	}
	return nil
}

// KeyOf returns the public key of a key, certificate or request, nil
// without one.
func KeyOf(snap *db.Snapshot, id int64) []byte {
	if k := findKey(snap, id); k != nil {
		return k.Public
	}
	if c := findCert(snap, id); c != nil {
		if x, err := pki.ParseCertificate(c.DER); err == nil {
			return x.RawSubjectPublicKeyInfo
		}
	}
	if r := findRequest(snap, id); r != nil {
		if x, err := pki.ParseCertificateRequest(r.DER); err == nil {
			return x.RawSubjectPublicKeyInfo
		}
	}
	return nil
}

// RevocableCerts lists the certificates for a public key that are valid and
// that a CA of the database can revoke.
func (h *Handle) RevocableCerts(ctx context.Context, snap *db.Snapshot, spki []byte) ([]*db.Cert, error) {
	l, err := h.DB.KeyCerts(ctx, spki)
	if err != nil {
		return nil, err
	}
	var out []*db.Cert
	for _, k := range l {
		if k.Trashed || k.Revoked || !k.NotAfter.After(time.Now()) {
			continue
		}
		if c, ca, err := h.issuerOf(snap, k.ID); err == nil && ca != nil {
			out = append(out, c)
		}
	}
	return out, nil
}

// revokeKeyCerts revokes the certificates RevocableCerts lists, as
// compromised.
func (h *Handle) revokeKeyCerts(ctx context.Context, tx *db.Tx, snap *db.Snapshot, certs []*db.Cert) error {
	for _, c := range certs {
		_, ca, err := h.issuerOf(snap, c.ID)
		if err != nil {
			return err
		}
		reason := 1
		if c.CA {
			reason = 2
		}
		if err := tx.Revoke(ctx, ca.ID, db.RevocationRow{Serial: c.Serial, Date: time.Now(), Reason: reason}); err != nil {
			return err
		}
		if err := tx.Record(ctx, db.AuditEntry{Action: "cert.revoke", ItemID: c.ID, Detail: fmt.Sprintf("serial %s, reason %d, with its key", c.Serial, reason),
			Data: revocationData(c.Serial, reason)}); err != nil {
			return err
		}
	}
	return nil
}

// BlockKey puts the public key of a key, certificate or request on the list
// of blocked keys, and with certs revokes its valid certificates in the same
// transaction. It returns how many it revoked.
func (h *Handle) BlockKey(ctx context.Context, itemID int64, certs bool) (revoked int, err error) {
	defer h.failed(ctx, &err, "key.block", itemID)
	snap, err := h.Snapshot(ctx)
	if err != nil {
		return 0, err
	}
	spki := KeyOf(snap, itemID)
	if spki == nil {
		return 0, errors.New("the item has no public key")
	}
	var l []*db.Cert
	if certs {
		if l, err = h.RevocableCerts(ctx, snap, spki); err != nil {
			return 0, err
		}
	}
	err = h.DB.Write(ctx, func(tx *db.Tx) error {
		ok, err := tx.BlockKey(ctx, spki, db.BlockedManual, "")
		if err != nil {
			return err
		}
		if ok {
			if err := tx.Record(ctx, db.AuditEntry{Action: "key.block", ItemID: itemID, Detail: db.KeyText(spki),
				Data: map[string]any{"key": db.KeyText(spki)}}); err != nil {
				return err
			}
		}
		return h.revokeKeyCerts(ctx, tx, snap, l)
	})
	h.changed(ctx)
	return len(l), err
}

// RevokeBlocked revokes the valid certificates of a blocked key.
func (h *Handle) RevokeBlocked(ctx context.Context, k *db.BlockedKey) (revoked int, err error) {
	snap, err := h.Snapshot(ctx)
	if err != nil {
		return 0, err
	}
	l, err := h.RevocableCerts(ctx, snap, k.SPKI)
	if err != nil {
		return 0, err
	}
	err = h.DB.Write(ctx, func(tx *db.Tx) error { return h.revokeKeyCerts(ctx, tx, snap, l) })
	h.changed(ctx)
	return len(l), err
}

// UnblockKey takes a key off the list. Revoked certificates stay revoked.
func (h *Handle) UnblockKey(ctx context.Context, k *db.BlockedKey) error {
	err := h.DB.Write(ctx, func(tx *db.Tx) error {
		ok, err := tx.UnblockKey(ctx, k)
		if !ok || err != nil {
			return err
		}
		return tx.Record(ctx, db.AuditEntry{Action: "key.unblock", Detail: db.KeyText(k.SPKI), Data: map[string]any{"key": db.KeyText(k.SPKI)}})
	})
	h.changed(ctx)
	return err
}
