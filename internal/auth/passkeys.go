package auth

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// PasskeysFile is the file in the state folder that holds the users'
// passkeys for the server login.
const PasskeysFile = "server-passkeys.json"

// MaxPasskeys is the most passkeys a user can have.
const MaxPasskeys = 32

// MaxPasskeyLabel is the longest passkey name, in characters.
const MaxPasskeyLabel = 64

// PRFSaltLen is the length of the salt every server passkey login asks the
// passkey's PRF for.
const PRFSaltLen = 32

// Errors of PasskeyStore.Add.
var (
	ErrPasskeyLabel     = errors.New("passkey name missing or too long")
	ErrPasskeyDuplicate = errors.New("a passkey with this name already exists")
	ErrPasskeyKnown     = errors.New("this passkey is already registered")
	ErrPasskeyTooMany   = errors.New("too many passkeys")
)

// Passkey is a WebAuthn credential that logs in to the server. It holds
// only public data: the credential's ID and public key.
type Passkey struct {
	ID           string    `json:"id"`             // random, names it in URLs
	User         string    `json:"user,omitempty"` // the ID of the user it signs in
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

type passkeyFile struct {
	// UserID is the administrator's user handle in a file from before
	// there were several users; it moves to Handles.
	UserID []byte `json:"user_id,omitempty"`
	// Handles are the users' WebAuthn user handles, by user ID: every
	// passkey is registered for its user's.
	Handles map[string][]byte `json:"user_handles"`
	// PRFSalt is what every server passkey login evaluates the passkey's
	// PRF over (a discoverable login cannot ask for one per passkey). A
	// database that opens with a server passkey stores it in its unlock
	// method, so it never changes. It is not secret.
	PRFSalt  []byte    `json:"prf_salt,omitempty"`
	Passkeys []Passkey `json:"passkeys"`
}

// PasskeyStore keeps the users' passkeys in a JSON file.
type PasskeyStore struct {
	path string
	mu   sync.Mutex
	f    passkeyFile
}

// ValidPasskeyLabel trims a passkey name and reports whether it can be used.
func ValidPasskeyLabel(label string) (string, bool) {
	label = strings.TrimSpace(label)
	n := len([]rune(label))
	return label, n > 0 && n <= MaxPasskeyLabel
}

// OpenPasskeys loads the passkeys from data/.openkca/server-passkeys.json.
// A missing file means none; a file that cannot be read is an error.
func OpenPasskeys(dataDir string) (*PasskeyStore, error) {
	p := &PasskeyStore{path: filepath.Join(dataDir, StateDir, PasskeysFile)}
	b, err := os.ReadFile(p.path)
	exists := err == nil
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(b, &p.f); err != nil {
			return nil, fmt.Errorf("%s: %w", p.path, err)
		}
		if p.f.UserID != nil && p.f.Handles == nil {
			p.f.Handles, p.f.UserID = map[string][]byte{AdministratorID: p.f.UserID}, nil
			for i := range p.f.Passkeys {
				p.f.Passkeys[i].User = AdministratorID
			}
		}
		for _, h := range p.f.Handles {
			if len(h) != handleLen {
				return nil, fmt.Errorf("%s: invalid user handle", p.path)
			}
		}
		if p.f.PRFSalt != nil && len(p.f.PRFSalt) != PRFSaltLen {
			return nil, fmt.Errorf("%s: invalid prf_salt", p.path)
		}
		for i := range p.f.Passkeys {
			k := &p.f.Passkeys[i]
			if k.ID == "" || len(k.CredentialID) == 0 || len(k.PublicKey) == 0 || p.f.Handles[k.User] == nil {
				return nil, fmt.Errorf("%s: passkey %d is incomplete", p.path, i+1)
			}
		}
	}
	if p.f.Handles == nil {
		p.f.Handles = map[string][]byte{}
	}
	if p.f.PRFSalt == nil {
		p.f.PRFSalt = make([]byte, PRFSaltLen)
		if _, err := rand.Read(p.f.PRFSalt); err != nil {
			return nil, err
		}
		// A file from before the salt gets it now: the logins from here
		// on ask for it. Without a file it is saved with the first passkey.
		if exists {
			if err := p.save(); err != nil {
				return nil, err
			}
		}
	}
	return p, nil
}

// handleLen is the length of a user handle.
const handleLen = 16

// Handle returns a user's WebAuthn user handle, a new random one at first:
// it is saved with their first passkey.
func (p *PasskeyStore) Handle(user string) []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	h := p.f.Handles[user]
	if h == nil {
		h = make([]byte, handleLen)
		if _, err := rand.Read(h); err != nil {
			panic(err)
		}
		p.f.Handles[user] = h
	}
	return bytes.Clone(h)
}

// KnownHandle reports whether handle belongs to a user.
func (p *PasskeyStore) KnownHandle(handle []byte) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, h := range p.f.Handles {
		if bytes.Equal(h, handle) {
			return true
		}
	}
	return false
}

// PRFSalt returns the salt every server passkey login asks the passkey's
// PRF for.
func (p *PasskeyStore) PRFSalt() []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	return bytes.Clone(p.f.PRFSalt)
}

// List returns a copy of a user's passkeys, oldest first.
func (p *PasskeyStore) List(user string) []Passkey {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.of(user)
}

func (p *PasskeyStore) of(user string) []Passkey {
	var out []Passkey
	for _, k := range p.f.Passkeys {
		if k.User == user {
			out = append(out, k)
		}
	}
	return out
}

// Total returns the number of passkeys of all users.
func (p *PasskeyStore) Total() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.f.Passkeys)
}

// Count returns the number of a user's passkeys.
func (p *PasskeyStore) Count(user string) int { return len(p.List(user)) }

// HasLabel reports whether a passkey of the user has this name
// (case-insensitive).
func (p *PasskeyStore) HasLabel(user, label string) bool {
	return hasLabel(p.List(user), label)
}

func hasLabel(list []Passkey, label string) bool {
	for i := range list {
		if strings.EqualFold(list[i].Label, label) {
			return true
		}
	}
	return false
}

// Add stores a new passkey of k.User and returns it with its ID.
func (p *PasskeyStore) Add(k Passkey) (Passkey, error) {
	label, ok := ValidPasskeyLabel(k.Label)
	if !ok {
		return k, ErrPasskeyLabel
	}
	k.Label = label
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.f.Handles[k.User] == nil {
		return k, errors.New("the passkey has no user")
	}
	own := p.of(k.User)
	if len(own) >= MaxPasskeys {
		return k, ErrPasskeyTooMany
	}
	if hasLabel(own, label) {
		return k, ErrPasskeyDuplicate
	}
	for i := range p.f.Passkeys {
		if bytes.Equal(p.f.Passkeys[i].CredentialID, k.CredentialID) {
			return k, ErrPasskeyKnown
		}
	}
	k.ID = NewID()[:22]
	if k.Created.IsZero() {
		k.Created = time.Now().UTC()
	}
	old := p.f.Passkeys
	p.f.Passkeys = append(append([]Passkey(nil), old...), k)
	if err := p.save(); err != nil {
		p.f.Passkeys = old
		return k, err
	}
	return k, nil
}

// Remove deletes the user's passkey with this ID and returns it.
func (p *PasskeyStore) Remove(user, id string) (Passkey, bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := range p.f.Passkeys {
		k := p.f.Passkeys[i]
		if k.ID != id || k.User != user {
			continue
		}
		old := p.f.Passkeys
		p.f.Passkeys = append(append([]Passkey(nil), old[:i]...), old[i+1:]...)
		if err := p.save(); err != nil {
			p.f.Passkeys = old
			return k, false, err
		}
		return k, true, nil
	}
	return Passkey{}, false, nil
}

// RemoveUser deletes everything of a user who was removed.
func (p *PasskeyStore) RemoveUser(user string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	h, ok := p.f.Handles[user]
	if !ok {
		return nil
	}
	old := p.f.Passkeys
	p.f.Passkeys = nil
	for _, k := range old {
		if k.User != user {
			p.f.Passkeys = append(p.f.Passkeys, k)
		}
	}
	delete(p.f.Handles, user)
	if len(old) == len(p.f.Passkeys) {
		return nil // at most a handle that was never saved, or is of no use
	}
	if err := p.save(); err != nil {
		p.f.Passkeys, p.f.Handles[user] = old, h
		return err
	}
	return nil
}

// ByCredential returns the passkey with this credential ID.
func (p *PasskeyStore) ByCredential(credID []byte) (Passkey, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := range p.f.Passkeys {
		if bytes.Equal(p.f.Passkeys[i].CredentialID, credID) {
			return p.f.Passkeys[i], true
		}
	}
	return Passkey{}, false
}

// Used records a login with a passkey: its new signature counter and the
// time.
func (p *PasskeyStore) Used(credID []byte, signCount uint32) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := range p.f.Passkeys {
		k := &p.f.Passkeys[i]
		if bytes.Equal(k.CredentialID, credID) {
			k.SignCount, k.LastUsed = signCount, time.Now().UTC()
			return p.save()
		}
	}
	return nil
}

func (p *PasskeyStore) save() error {
	b, err := json.MarshalIndent(&p.f, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p.path), 0o700); err != nil {
		return err
	}
	return writeFileAtomic(p.path, append(b, '\n'), 0o600)
}
