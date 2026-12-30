package store

import (
	"context"
	"crypto"
	"errors"
	"fmt"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/keyprovider"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/vault"
)

// Private keys are reached through key providers (package keyprovider). All
// that signs certificates, requests and CRLs asks unlock for a signer, which
// may be of any type. Only what needs the key itself (exports, SSH and
// OpenPGP keys, a new password for the key) asks keyDER or rawKey, and that
// works only for keys whose provider gives them away.

var (
	errTokenKey      = errors.New("the key is on a security token, which OpenKCA does not access")
	errNotExportable = errors.New("the private key cannot be taken out of where it is stored")
)

// keyAlgorithm names the algorithm of a public key as stored, and its size.
func keyAlgorithm(spki []byte) (string, int) {
	code, bits := pki.StoredKeyType(spki)
	return pki.KeyTypeText(code), bits
}

// databaseProvider returns the provider of the database's own keys.
func (h *Handle) databaseProvider() keyprovider.Provider {
	if h.store.databaseKeys != nil {
		return h.store.databaseKeys(h)
	}
	return databaseKeys{h}
}

// storedKey reads a key and finds its provider.
func (h *Handle) storedKey(ctx context.Context, keyID int64, keyType string) (keyprovider.Provider, keyprovider.Key, error) {
	sk, err := h.DB.StoredPrivateKey(ctx, keyID)
	if err != nil {
		return nil, keyprovider.Key{}, fmt.Errorf("%w: %v", ErrNoPrivateKey, err)
	}
	k := keyprovider.Key{ID: keyID, Algorithm: keyType, SPKI: sk.Public, Protection: sk.Protection, Material: sk.Blob}
	switch sk.Protection {
	case db.ProtDEK, db.ProtPassword:
		return h.databaseProvider(), k, nil
	case db.ProtToken:
		return nil, k, errTokenKey
	}
	return nil, k, ErrNoPrivateKey
}

// unlock returns a signer for the private key of item keyID. Its Go type
// says nothing about the key.
func (h *Handle) unlock(ctx context.Context, keyID int64, keyType string, kr *vault.Keyring, kp KeyPasswords) (crypto.Signer, error) {
	p, k, err := h.storedKey(ctx, keyID, keyType)
	if err != nil {
		return nil, err
	}
	return p.Signer(ctx, k, keyprovider.Credentials{Keyring: kr, Password: kp[keyID]})
}

// keyDER returns the unencrypted PKCS#8 PrivateKeyInfo of a stored key.
// The caller clears it.
func (h *Handle) keyDER(ctx context.Context, keyID int64, keyType string, kr *vault.Keyring, kp KeyPasswords) ([]byte, error) {
	p, k, err := h.storedKey(ctx, keyID, keyType)
	if err != nil {
		return nil, err
	}
	e, ok := p.(keyprovider.Exporter)
	if !ok {
		return nil, errNotExportable
	}
	return e.PKCS8(ctx, k, keyprovider.Credentials{Keyring: kr, Password: kp[keyID]})
}

// rawKey returns a stored private key itself, as the type pki.ParsePKCS8
// gives it.
func (h *Handle) rawKey(ctx context.Context, k *db.Key, kr *vault.Keyring, kp KeyPasswords) (crypto.Signer, error) {
	if k == nil || !k.HasPrivate {
		return nil, ErrNoPrivateKey
	}
	der, err := h.keyDER(ctx, k.ID, k.KeyType, kr, kp)
	if err != nil {
		return nil, err
	}
	defer clear(der)
	return pki.ParsePKCS8(der)
}

// generateKey makes a key that insertCreated stores. It must not run inside
// a database transaction.
func (h *Handle) generateKey(ctx context.Context, spec pki.KeySpec, kr *vault.Keyring) (*keyprovider.Created, error) {
	g, ok := h.databaseProvider().(keyprovider.Generator)
	if !ok {
		return nil, errors.New("keys cannot be generated here")
	}
	return g.Generate(ctx, spec, keyprovider.Credentials{Keyring: kr})
}

// importKey takes over an unencrypted PKCS#8 PrivateKeyInfo. It must not run
// inside a database transaction.
func (h *Handle) importKey(ctx context.Context, pkcs8, spki []byte, kr *vault.Keyring) (*keyprovider.Created, error) {
	i, ok := h.databaseProvider().(keyprovider.Importer)
	if !ok {
		return nil, errors.New("keys cannot be imported here")
	}
	return i.Import(ctx, pkcs8, spki, keyprovider.Credentials{Keyring: kr})
}

// insertCreated stores a generated key as a new item.
func insertCreated(ctx context.Context, tx *db.Tx, name, comment string, c *keyprovider.Created) (int64, error) {
	typ, bits := keyAlgorithm(c.SPKI)
	return tx.InsertKey(ctx, db.NewKey{Name: name, Comment: comment, Source: db.SourceGenerated, KeyType: typ, Len: bits,
		SPKI: c.SPKI, Private: c.Material, Protection: c.Protection})
}

// CheckKey signs nothing: it opens a key and reports its algorithm and
// whether it matches its public key. password is the key's own password
// (ignored for other keys); a wrong one returns ErrNeedKeyPassword.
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
