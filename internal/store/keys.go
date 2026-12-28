package store

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"log/slog"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/vault"
)

// keyAlgorithm names the algorithm of a public key as stored, and its size.
func keyAlgorithm(spki []byte) (string, int) {
	code, bits := pki.StoredKeyType(spki)
	return pki.KeyTypeText(code), bits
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

// keyDER returns the unencrypted PKCS#8 PrivateKeyInfo of a stored key.
// The caller clears it. A key with its own password still in its imported form
// is re-sealed in OpenKCA's form once its password has opened it.
func (h *Handle) keyDER(ctx context.Context, keyID int64, keyType string, kr *vault.Keyring, kp KeyPasswords) ([]byte, error) {
	sk, err := h.DB.StoredPrivateKey(ctx, keyID)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoPrivateKey, err)
	}
	switch sk.Protection {
	case db.ProtToken:
		return nil, errors.New("the key is on a security token, which OpenKCA does not access")
	case db.ProtPassword:
		pw := kp[keyID]
		if len(pw) == 0 {
			return nil, ErrNeedKeyPassword
		}
		if vault.Mode(sk.Blob) == vault.ModePassword {
			der, err := vault.OpenWithPassword(sk.Blob, sk.Public, pw)
			if errors.Is(err, vault.ErrWrongPassword) {
				h.AuditFailure(ctx, "key.unlock_failed", keyID, "wrong key password")
				return nil, ErrNeedKeyPassword
			}
			return der, err
		}
		der, err := legacyDER(sk.Blob, keyType, pw)
		if errors.Is(err, pki.ErrWrongPassword) {
			h.AuditFailure(ctx, "key.unlock_failed", keyID, "wrong key password")
			return nil, ErrNeedKeyPassword
		}
		if err != nil {
			return nil, err
		}
		h.upgradeOwnPassword(ctx, keyID, sk.Public, der, pw, kr)
		return der, nil
	}
	if kr == nil {
		return nil, vault.ErrLocked
	}
	if vault.Mode(sk.Blob) != vault.ModeDEK {
		return nil, fmt.Errorf("key %d is not stored in OpenKCA's format", keyID)
	}
	return kr.Open(sk.Blob, sk.Public)
}

// upgradeOwnPassword re-seals a key with its own password from its imported form
// into OpenKCA's form. Failure only costs the upgrade, so it is logged.
func (h *Handle) upgradeOwnPassword(ctx context.Context, keyID int64, spki, der, pw []byte, kr *vault.Keyring) {
	blob, err := vault.SealWithPassword(der, spki, pw, cost(ctx, h.DB))
	if err == nil {
		err = h.DB.Write(ctx, func(tx *db.Tx) error {
			if err := tx.UpdatePrivateKey(ctx, keyID, blob, db.ProtPassword); err != nil {
				return err
			}
			return tx.Audit(ctx, "key.upgrade", keyID, "own password, from the imported encryption")
		})
	}
	if err != nil {
		slog.Warn("upgrading a key with its own password failed", "db", h.Name, "id", keyID, "err", err)
		return
	}
	slog.Info("key with its own password upgraded to OpenKCA's format", "db", h.Name, "id", keyID)
	h.changed(ctx)
}

// unlock decrypts and parses the private key of item keyID.
func (h *Handle) unlock(ctx context.Context, keyID int64, keyType string, kr *vault.Keyring, kp KeyPasswords) (crypto.Signer, error) {
	der, err := h.keyDER(ctx, keyID, keyType, kr, kp)
	if err != nil {
		return nil, err
	}
	defer clear(der)
	return pki.ParsePKCS8(der)
}

// sealKey encodes key and seals it with the DEK.
func sealKey(kr *vault.Keyring, key crypto.Signer, spki []byte) ([]byte, error) {
	der, err := pki.MarshalPKCS8(key)
	if err != nil {
		return nil, fmt.Errorf("pkcs8: %w", err)
	}
	defer clear(der)
	return kr.Seal(der, spki)
}

// CheckKey decrypts a key and reports its algorithm and whether it
// matches its public key. password is the key's own password (ignored for
// other keys); a wrong one returns ErrNeedKeyPassword.
func (h *Handle) CheckKey(ctx context.Context, k *db.Key, kr *vault.Keyring, password []byte) (algorithm string, ok bool, err error) {
	var kp KeyPasswords
	if len(password) > 0 {
		kp = KeyPasswords{k.ID: password}
	}
	priv, err := h.unlock(ctx, k.ID, k.KeyType, kr, kp)
	if err != nil {
		return "", false, err
	}
	ok, err = pki.MatchesPublic(priv, k.Public)
	return pki.KeyAlgorithm(priv), ok, err
}
