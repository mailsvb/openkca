package auth

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"
)

// MaxPasskeys is the most passkeys and security keys a user can have
// together.
const MaxPasskeys = 32

// MaxPasskeyLabel is the longest name of a passkey or security key, in
// characters.
const MaxPasskeyLabel = 64

// The types of a Passkey. They are the names of the same unlock methods of
// a database.
const (
	TypePasskey     = "passkey"
	TypeSecurityKey = "security_key"
)

// Errors of adding a passkey or security key.
var (
	ErrPasskeyLabel     = errors.New("passkey name missing or too long")
	ErrPasskeyDuplicate = errors.New("a passkey with this name already exists")
	ErrPasskeyKnown     = errors.New("this passkey is already registered")
	ErrPasskeyTooMany   = errors.New("too many passkeys")
	ErrNoPasskey        = errors.New("there is no such passkey")
)

// Passkey is a WebAuthn credential that signs a user in to the server: a
// passkey, which says itself whose it is, or a security key, which is used
// with the username. It holds only public data: the credential's ID and
// public key.
type Passkey struct {
	ID           string    `json:"id"`             // random, names it in URLs
	Type         string    `json:"type,omitempty"` // TypeSecurityKey, else a passkey
	User         string    `json:"-"`              // the ID of the user it signs in
	Label        string    `json:"label"`
	CredentialID []byte    `json:"credential_id"`
	PublicKey    []byte    `json:"public_key"`
	AAGUID       []byte    `json:"aaguid,omitempty"`
	SignCount    uint32    `json:"sign_count"`
	Transports   []string  `json:"transports,omitempty"`
	Flags        byte      `json:"flags"`
	Created      time.Time `json:"created"`
	LastUsed     time.Time `json:"last_used,omitzero"`
}

// SecurityKey reports whether it is a security key.
func (k *Passkey) SecurityKey() bool { return k.Type == TypeSecurityKey }

// ValidPasskeyLabel trims a passkey name and reports whether it can be used.
func ValidPasskeyLabel(label string) (string, bool) {
	label = strings.TrimSpace(label)
	n := len([]rune(label))
	return label, n > 0 && n <= MaxPasskeyLabel
}

// handleLen is the length of a user handle.
const handleLen = 16

// newKey checks a new key and gives it its ID.
func newKey(k Passkey) (Passkey, error) {
	var ok bool
	if k.Label, ok = ValidPasskeyLabel(k.Label); !ok {
		return k, ErrPasskeyLabel
	}
	if k.Type != TypeSecurityKey {
		k.Type = TypePasskey
	}
	k.ID = NewID()[:22]
	if k.Created.IsZero() {
		k.Created = time.Now().UTC()
	}
	return k, nil
}

// PasskeyStore is the passkeys and security keys of a UserStore's users.
type PasskeyStore struct{ s *UserStore }

// Passkeys returns the users' passkeys and security keys.
func (s *UserStore) Passkeys() *PasskeyStore { return &PasskeyStore{s} }

// KnownHandle reports whether handle belongs to a user.
func (p *PasskeyStore) KnownHandle(handle []byte) bool {
	p.s.mu.Lock()
	defer p.s.mu.Unlock()
	return slices.ContainsFunc(p.s.f.Users, func(u User) bool { return len(handle) > 0 && bytes.Equal(u.Handle, handle) })
}

// PRFSalt returns the salt every login with a passkey or security key asks
// its PRF for.
func (p *PasskeyStore) PRFSalt() []byte {
	p.s.mu.Lock()
	defer p.s.mu.Unlock()
	return bytes.Clone(p.s.f.PRFSalt)
}

// List returns a user's passkeys and security keys, oldest first.
func (p *PasskeyStore) List(user string) []Passkey {
	u, _ := p.s.ByID(user)
	return slices.Clone(u.Keys)
}

// Total returns the number of passkeys and of security keys of all users.
func (p *PasskeyStore) Total() (passkeys, securityKeys int) {
	p.s.mu.Lock()
	defer p.s.mu.Unlock()
	for _, u := range p.s.f.Users {
		for i := range u.Keys {
			if u.Keys[i].SecurityKey() {
				securityKeys++
			} else {
				passkeys++
			}
		}
	}
	return passkeys, securityKeys
}

// Count returns the number of a user's passkeys and security keys.
func (p *PasskeyStore) Count(user string) int {
	u, _ := p.s.ByID(user)
	return len(u.Keys)
}

// HasLabel reports whether a key of the user has this name.
func (p *PasskeyStore) HasLabel(user, label string) bool {
	u, _ := p.s.ByID(user)
	return u.HasLabel(label)
}

// Add stores a new passkey or security key of k.User and returns it with
// its ID.
func (p *PasskeyStore) Add(k Passkey) (Passkey, error) {
	k, err := newKey(k)
	if err != nil {
		return k, err
	}
	if _, known := p.ByCredential(k.CredentialID); known {
		return k, ErrPasskeyKnown
	}
	err = p.s.update(k.User, func(u *User) error {
		switch {
		case len(u.Keys) >= MaxPasskeys:
			return ErrPasskeyTooMany
		case u.HasLabel(k.Label):
			return ErrPasskeyDuplicate
		}
		u.Keys = append(u.Keys, k)
		return nil
	})
	return k, err
}

// Rename gives a user's passkey or security key another name.
func (p *PasskeyStore) Rename(user, id, label string) error {
	label, ok := ValidPasskeyLabel(label)
	if !ok {
		return ErrPasskeyLabel
	}
	return p.s.update(user, func(u *User) error {
		i := slices.IndexFunc(u.Keys, func(k Passkey) bool { return k.ID == id })
		if i < 0 {
			return ErrNoPasskey
		}
		if u.HasLabel(label) && !strings.EqualFold(u.Keys[i].Label, label) {
			return ErrPasskeyDuplicate
		}
		u.Keys[i].Label = label
		return nil
	})
}

// Remove deletes those of the user's passkeys and security keys whose IDs
// are given, and returns them. What the user can sign in with last stays:
// then nothing is removed (ErrLastLogin).
func (p *PasskeyStore) Remove(user string, ids ...string) (removed []Passkey, err error) {
	err = p.s.update(user, func(u *User) error {
		var keep []Passkey
		removed = nil
		for _, k := range u.Keys {
			if slices.Contains(ids, k.ID) {
				removed = append(removed, k)
			} else {
				keep = append(keep, k)
			}
		}
		if len(removed) == 0 {
			return ErrNoPasskey
		}
		u.Keys = keep
		if u.Logins() == 0 {
			return ErrLastLogin
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return removed, nil
}

// ByCredential returns the passkey or security key with this credential ID.
func (p *PasskeyStore) ByCredential(credID []byte) (Passkey, bool) {
	p.s.mu.Lock()
	defer p.s.mu.Unlock()
	for _, u := range p.s.f.Users {
		for i := range u.Keys {
			if bytes.Equal(u.Keys[i].CredentialID, credID) {
				return u.Keys[i], true
			}
		}
	}
	return Passkey{}, false
}

// Used records a login with a key: its new signature counter and the time.
func (p *PasskeyStore) Used(k Passkey, signCount uint32) error {
	return p.s.update(k.User, func(u *User) error {
		for i := range u.Keys {
			if u.Keys[i].ID == k.ID {
				u.Keys[i].SignCount, u.Keys[i].LastUsed = signCount, time.Now().UTC()
			}
		}
		return nil
	})
}

// LoginKeys returns the IDs of the security keys that sign in the user with
// this name, and the user. For a name without any it makes some up, always
// the same ones, and returns no user: whoever asks cannot tell whether
// there is such a user, or whether they have a security key.
func (p *PasskeyStore) LoginKeys(username string) (ids [][]byte, u User, ok bool) {
	u, ok = p.s.byName(username)
	for i := range u.Keys {
		if u.Keys[i].SecurityKey() {
			ids = append(ids, u.Keys[i].CredentialID)
		}
	}
	if len(ids) > 0 {
		return ids, u, ok
	}
	// As long as real ones, which differ by model.
	lens := map[int]bool{}
	p.s.mu.Lock()
	for _, o := range p.s.f.Users {
		for i := range o.Keys {
			if o.Keys[i].SecurityKey() {
				lens[len(o.Keys[i].CredentialID)] = true
			}
		}
	}
	key := p.s.f.DecoyKey
	p.s.mu.Unlock()
	all := []int{}
	for n := range lens {
		all = append(all, n)
	}
	slices.Sort(all)
	if len(all) == 0 {
		all = []int{48}
	}
	name, _ := ValidUsername(username)
	random := func(n int) (out []byte) {
		for i := uint32(0); len(out) < n; i++ {
			m := hmac.New(sha256.New, key)
			m.Write(binary.BigEndian.AppendUint32(nil, i))
			m.Write([]byte(foldName(name)))
			out = m.Sum(out)
		}
		return out[:n]
	}
	b := random(2 + 2*all[len(all)-1])
	n := all[int(b[0])%len(all)]
	ids = append(ids, b[2:2+n])
	if b[1]&3 == 0 { // some people have a second one
		ids = append(ids, b[2+n:2+2*n])
	}
	return ids, User{}, false
}

// oldPasskeysFile held the passkeys until version 2 of the users' file.
const oldPasskeysFile = "server-passkeys.json"

type oldPasskeys struct {
	Handles  map[string][]byte
	PRFSalt  []byte
	Passkeys []Passkey
}

// readOldPasskeys reads the passkeys of a version 1 installation, nil when
// there are none. A file that cannot be read is an error.
func readOldPasskeys(path string) (*oldPasskeys, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var f struct {
		// UserID is the administrator's user handle in a file from before
		// there were several users.
		UserID   []byte            `json:"user_id"`
		Handles  map[string][]byte `json:"user_handles"`
		PRFSalt  []byte            `json:"prf_salt"`
		Passkeys []struct {
			Passkey
			User string `json:"user"`
		} `json:"passkeys"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	old := &oldPasskeys{Handles: f.Handles, PRFSalt: f.PRFSalt}
	alone := f.UserID != nil && f.Handles == nil
	if alone {
		old.Handles = map[string][]byte{AdministratorID: f.UserID}
	}
	for _, h := range old.Handles {
		if len(h) != handleLen {
			return nil, fmt.Errorf("%s: invalid user handle", path)
		}
	}
	if f.PRFSalt != nil && len(f.PRFSalt) != secretLen {
		return nil, fmt.Errorf("%s: invalid prf_salt", path)
	}
	for i, k := range f.Passkeys {
		k.Passkey.User = k.User
		if alone {
			k.Passkey.User = AdministratorID
		}
		if k.ID == "" || len(k.CredentialID) == 0 || len(k.PublicKey) == 0 || old.Handles[k.Passkey.User] == nil {
			return nil, fmt.Errorf("%s: passkey %d is incomplete", path, i+1)
		}
		k.Passkey.Type = TypePasskey
		old.Passkeys = append(old.Passkeys, k.Passkey)
	}
	return old, nil
}
