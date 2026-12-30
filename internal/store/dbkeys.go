package store

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"log/slog"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/keyprovider"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/vault"
)

// databaseKeys is the key provider of the keys in the database, sealed
// with its data key or with a password of their own. New keys are sealed
// with the data key.
type databaseKeys struct{ h *Handle }

var (
	_ keyprovider.Generator = databaseKeys{}
	_ keyprovider.Importer  = databaseKeys{}
	_ keyprovider.Exporter  = databaseKeys{}
)

// Signer decrypts and parses a key.
func (d databaseKeys) Signer(ctx context.Context, k keyprovider.Key, c keyprovider.Credentials) (crypto.Signer, error) {
	der, err := d.PKCS8(ctx, k, c)
	if err != nil {
		return nil, err
	}
	defer clear(der)
	return pki.ParsePKCS8(der)
}

// Generate makes a key; its Signer is the key itself.
func (d databaseKeys) Generate(_ context.Context, spec pki.KeySpec, c keyprovider.Credentials) (*keyprovider.Created, error) {
	key, err := pki.GenerateKey(spec)
	if err != nil {
		return nil, err
	}
	spki, err := pki.MarshalPublicKey(key.Public())
	if err != nil {
		return nil, err
	}
	blob, err := sealKey(c.Keyring, key, spki)
	if err != nil {
		return nil, err
	}
	return &keyprovider.Created{SPKI: spki, Protection: db.ProtDEK, Material: blob, Signer: key}, nil
}

// Import seals a key without parsing it, so keys of algorithms OpenKCA
// cannot compute with are kept as well.
func (d databaseKeys) Import(_ context.Context, pkcs8, spki []byte, c keyprovider.Credentials) (*keyprovider.Created, error) {
	if c.Keyring == nil {
		return nil, vault.ErrLocked
	}
	blob, err := c.Keyring.Seal(pkcs8, spki)
	if err != nil {
		return nil, err
	}
	return &keyprovider.Created{SPKI: spki, Protection: db.ProtDEK, Material: blob}, nil
}

// PKCS8 decrypts a key. One with its own password still in its imported
// form is re-sealed in OpenKCA's form once its password has opened it.
func (d databaseKeys) PKCS8(ctx context.Context, k keyprovider.Key, c keyprovider.Credentials) ([]byte, error) {
	if k.Protection == db.ProtPassword {
		return d.openOwnPassword(ctx, k, c)
	}
	if c.Keyring == nil {
		return nil, vault.ErrLocked
	}
	if vault.Mode(k.Material) != vault.ModeDEK {
		return nil, fmt.Errorf("key %d is not stored in OpenKCA's format", k.ID)
	}
	return c.Keyring.Open(k.Material, k.SPKI)
}

func (d databaseKeys) openOwnPassword(ctx context.Context, k keyprovider.Key, c keyprovider.Credentials) ([]byte, error) {
	if len(c.Password) == 0 {
		return nil, ErrNeedKeyPassword
	}
	var der []byte
	var err error
	imported := vault.Mode(k.Material) != vault.ModePassword
	if imported {
		der, err = legacyDER(k.Material, k.Algorithm, c.Password)
	} else {
		der, err = vault.OpenWithPassword(k.Material, k.SPKI, c.Password)
	}
	if errors.Is(err, vault.ErrWrongPassword) {
		d.h.AuditFailure(ctx, "key.unlock_failed", k.ID, "wrong key password")
		return nil, ErrNeedKeyPassword
	}
	if err != nil {
		return nil, err
	}
	if imported {
		d.upgradeOwnPassword(ctx, k, der, c.Password)
	}
	return der, nil
}

// upgradeOwnPassword re-seals a key with its own password from its imported form
// into OpenKCA's form. Failure only costs the upgrade, so it is logged.
func (d databaseKeys) upgradeOwnPassword(ctx context.Context, k keyprovider.Key, der, pw []byte) {
	h := d.h
	blob, err := vault.SealWithPassword(der, k.SPKI, pw, cost(ctx, h.DB))
	if err == nil {
		err = h.DB.Write(ctx, func(tx *db.Tx) error {
			if err := tx.UpdatePrivateKey(ctx, k.ID, blob, db.ProtPassword); err != nil {
				return err
			}
			return tx.Audit(ctx, "key.upgrade", k.ID, "own password, from the imported encryption")
		})
	}
	if err != nil {
		slog.Warn("upgrading a key with its own password failed", "db", h.Name, "id", k.ID, "err", err)
		return
	}
	slog.Info("key with its own password upgraded to OpenKCA's format", "db", h.Name, "id", k.ID)
	h.changed(ctx)
}

// legacyDER decrypts a key in an imported form (encrypted PKCS#8 or the
// legacy 3DES form) to an unencrypted PKCS#8 PrivateKeyInfo. Encrypted
// PKCS#8 is decrypted without parsing the key, so keys of algorithms OpenKCA
// cannot compute with survive.
func legacyDER(blob []byte, keyType string, password []byte) ([]byte, error) {
	if pki.IsEncryptedPKCS8(blob) {
		return pki.DecryptPKCS8(blob, password)
	}
	key, _, err := pki.DecryptPrivateKey(blob, keyType, password)
	if err != nil {
		return nil, err
	}
	return pki.MarshalPKCS8(key)
}

// sealKey encodes key and seals it with the DEK.
func sealKey(kr *vault.Keyring, key crypto.Signer, spki []byte) ([]byte, error) {
	if kr == nil {
		return nil, vault.ErrLocked
	}
	der, err := pki.MarshalPKCS8(key)
	if err != nil {
		return nil, fmt.Errorf("pkcs8: %w", err)
	}
	defer clear(der)
	return kr.Seal(der, spki)
}
