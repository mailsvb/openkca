// Package keyprovider is how OpenKCA reaches private keys, wherever they
// are. A provider holds keys and signs with them. The only one so far is
// the database itself, whose keys are sealed with its data key or with a
// password of their own (package store); others can keep them outside, such
// as in an HSM.
//
// A provider has to implement only Provider. What else it can do shows in
// the other interfaces it implements: keys of one that is no Exporter
// never leave it.
//
// Implementations must be safe for concurrent use.
package keyprovider

import (
	"context"
	"crypto"

	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/vault"
)

// Key is a stored key as its provider sees it.
type Key struct {
	ID         int64  // the key's item in the database
	Algorithm  string // as stored with the key
	SPKI       []byte // DER SubjectPublicKeyInfo
	Protection int    // db.ProtDEK, db.ProtPassword
	Material   []byte // what the provider gave the database to store: the sealed key, or how to find it
}

// Credentials are what opens a key, as far as the caller has them.
type Credentials struct {
	Keyring  *vault.Keyring // the unlocked database's data key
	Password []byte         // the key's own password
}

// Created is a key new to a provider, with what the database stores of it.
type Created struct {
	SPKI       []byte // DER SubjectPublicKeyInfo
	Protection int
	Material   []byte
	Signer     crypto.Signer // nil for an imported key
}

// Provider signs with the keys it holds.
type Provider interface {
	// Signer returns a signer for a key. Callers must not look at its Go
	// type: it says nothing about the key. ctx also covers the signatures,
	// since crypto.Signer takes none.
	Signer(ctx context.Context, k Key, c Credentials) (crypto.Signer, error)
}

// Generator is a Provider that can make new keys.
type Generator interface {
	Provider
	// Generate makes a key. It is not called inside a database
	// transaction: when storing the key fails afterwards, it stays with
	// the provider.
	Generate(ctx context.Context, spec pki.KeySpec, c Credentials) (*Created, error)
}

// Importer is a Provider that can take over existing keys.
type Importer interface {
	Provider
	// Import stores an unencrypted PKCS#8 PrivateKeyInfo with the given
	// public key. The caller clears pkcs8. As with Generate, it is not
	// called inside a database transaction.
	Import(ctx context.Context, pkcs8, spki []byte, c Credentials) (*Created, error)
}

// Exporter is a Provider that gives keys away.
type Exporter interface {
	Provider
	// PKCS8 returns the unencrypted PKCS#8 PrivateKeyInfo of a key. The
	// caller clears it.
	PKCS8(ctx context.Context, k Key, c Credentials) ([]byte, error)
}
