package auth

import (
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/text/unicode/norm"

	"github.com/mailsvb/openkca/internal/vault"
)

// UsersFile is the file in the state folder that holds who can sign in to
// the server and with what: passwords, passkeys, security keys and backup
// codes. They are in one file so that restoring an account replaces them in
// one step.
const UsersFile = "server-users.json"

// DefaultUsername is the administrator's name unless another one is chosen,
// and the one an installation from before the account gets.
const DefaultUsername = "admin"

// MaxUsername is the longest username, in characters.
const MaxUsername = 64

// MinPassword is the shortest password of a user, in bytes.
const MinPassword = 8

// MaxUsers is the most users a server can have.
const MaxUsers = 1000

// usersVersion is the version of the users' file. Version 1 had no number
// and kept the passkeys in a file of their own (oldPasskeysFile).
const usersVersion = 2

// secretLen is the length of the random values of the users' file.
const secretLen = 32

// InviteFor is how long a one-time link is valid (a variable for tests).
var InviteFor = 24 * time.Hour

// Role is what a user may do.
type Role string

// There is always exactly one administrator, made at the first start: that
// user cannot be removed or deactivated, and nobody else can get the role.
// Everyone else is a manager.
const (
	Administrator Role = "administrator"
	Manager       Role = "manager"
)

// AdministratorID is the ID of the administrator.
const AdministratorID = "administrator"

// User is someone who can sign in to the server: with a password, passkeys
// and security keys, of which there is always at least one, except while
// they have to set one up with a one-time link. The slices are never
// changed in place, so a copy of a User stays as it was.
type User struct {
	ID       string `json:"id"` // names the user in URLs and sessions; never changes
	Username string `json:"username"`
	Role     Role   `json:"role"`
	// PasswordHash is an argon2id hash (HashPassword), "" for none.
	PasswordHash string    `json:"password_hash,omitempty"`
	Created      time.Time `json:"created"`
	// PasswordSet is when the password was last set, zero when it is from
	// before the account.
	PasswordSet  time.Time `json:"password_set,omitzero"`
	PasswordUsed time.Time `json:"password_used,omitzero"`
	// Handle is the user's WebAuthn user handle: every passkey is
	// registered for its user's.
	Handle []byte `json:"user_handle,omitempty"`
	// Keys are the user's passkeys and security keys, oldest first.
	Keys []Passkey `json:"passkeys,omitempty"`
	// BackupCode lets the user restore the account, nil for none.
	BackupCode *BackupCode `json:"backup_code,omitempty"`
	LastLogin  time.Time   `json:"last_login,omitzero"`
	Disabled   bool        `json:"disabled,omitempty"`
	// InviteHash is the hash of the token of a one-time link, valid until
	// InviteUntil; "" when there is none.
	InviteHash  string    `json:"invite_hash,omitempty"`
	InviteUntil time.Time `json:"invite_until,omitzero"`
}

// Admin reports whether the user is the administrator.
func (u User) Admin() bool { return u.Role == Administrator }

// Invited reports whether the user has a one-time link that still works.
func (u User) Invited() bool { return u.InviteHash != "" && time.Now().Before(u.InviteUntil) }

// BackupCode is a user's backup code. It is random, so a plain hash of it
// is enough.
type BackupCode struct {
	ID      string    `json:"id"` // names the code, not secret
	Hash    string    `json:"hash"`
	Created time.Time `json:"created"`
}

// Logins counts what the user can sign in with. A backup code is not among
// them: it only leads to a new one.
func (u User) Logins() int {
	n := len(u.Keys)
	if u.PasswordHash != "" {
		n++
	}
	return n
}

// Key returns the user's passkey or security key with this ID.
func (u User) Key(id string) (Passkey, bool) {
	if i := slices.IndexFunc(u.Keys, func(k Passkey) bool { return k.ID == id }); i >= 0 {
		return u.Keys[i], true
	}
	return Passkey{}, false
}

// HasLabel reports whether one of the user's keys has this name
// (case-insensitive).
func (u User) HasLabel(label string) bool {
	return slices.ContainsFunc(u.Keys, func(k Passkey) bool { return strings.EqualFold(k.Label, label) })
}

// NewLogin is what a user signs in with from now on: the hash of a
// password, or a passkey or security key.
type NewLogin struct {
	PasswordHash string
	Key          *Passkey
}

// Errors of UserStore.
var (
	ErrUsername      = errors.New("invalid username")
	ErrUsernameTaken = errors.New("there is a user with this name already")
	ErrNoUser        = errors.New("there is no such user")
	ErrAdministrator = errors.New("not possible for the administrator")
	ErrTooManyUsers  = errors.New("too many users")
	ErrInvite        = errors.New("the one-time link is not valid")
	ErrLastLogin     = errors.New("the last password, passkey or security key of a user cannot be removed")
	ErrBackupCode    = errors.New("the backup code was replaced or removed")
)

type usersFile struct {
	Version int `json:"version"`
	// PRFSalt is what every login with a passkey or security key evaluates
	// its PRF over (a discoverable login cannot ask for one per passkey). A
	// database that opens with a server passkey stores it in its unlock
	// method, so it never changes. It is not secret.
	PRFSalt []byte `json:"prf_salt,omitempty"`
	// DecoyKey makes up the security keys of usernames that have none
	// (LoginKeys). It is secret.
	DecoyKey []byte `json:"decoy_key,omitempty"`
	Users    []User `json:"users"`

	old *oldPasskeys // passkeys of a version 1 file still to be taken over
}

// UserStore keeps the users in a JSON file.
type UserStore struct {
	path string
	mu   sync.Mutex
	f    usersFile // without users: there is not even an administrator yet
}

// ValidUsername trims a username and reports whether it can be used:
// letters, digits and . _ - @ +, which stay readable in logs.
func ValidUsername(name string) (string, bool) {
	name = norm.NFC.String(strings.TrimSpace(name))
	n := 0
	for _, c := range name {
		if !unicode.IsLetter(c) && !unicode.IsDigit(c) && !unicode.IsMark(c) && !strings.ContainsRune("._-@+", c) {
			return name, false
		}
		n++
	}
	return name, n > 0 && n <= MaxUsername
}

// OpenUsers loads the users from data/.openkca/server-users.json. A missing
// file means that there are none yet; one that cannot be read or is not
// complete is an error, so that nobody can take the server over by damaging
// it.
func OpenUsers(dataDir string) (*UserStore, error) {
	s := &UserStore{path: filepath.Join(dataDir, StateDir, UsersFile)}
	f, upgrade, err := s.load()
	if err != nil {
		return nil, err
	}
	s.f = f
	if upgrade && len(f.Users) > 0 {
		if err := s.change(func(l []User) ([]User, error) { return l, nil }); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// load reads the file. upgrade means that it is of an older version, or
// not there yet: what it holds is of this version already.
func (s *UserStore) load() (f usersFile, upgrade bool, err error) {
	b, err := os.ReadFile(s.path)
	missing := errors.Is(err, os.ErrNotExist)
	if err != nil && !missing {
		return f, false, err
	}
	if !missing {
		if err := json.Unmarshal(b, &f); err != nil {
			return f, false, fmt.Errorf("%s: %w", s.path, err)
		}
		if f.Version > usersVersion {
			return f, false, fmt.Errorf("%s: made by a newer version of OpenKCA", s.path)
		}
		// A file from before there were several users has only the
		// administrator, without ID and role.
		if len(f.Users) == 1 && f.Users[0].ID == "" && f.Users[0].Role == "" {
			f.Users[0].ID, f.Users[0].Role = AdministratorID, Administrator
		}
	}
	if f.Version < usersVersion {
		if f.old, err = readOldPasskeys(filepath.Join(filepath.Dir(s.path), oldPasskeysFile)); err != nil {
			return f, false, err
		}
		upgrade = true
		f.complete()
	}
	if missing {
		return f, true, nil
	}
	if err := f.valid(); err != nil {
		return f, false, fmt.Errorf("%s: %w", s.path, err)
	}
	return f, upgrade, nil
}

// complete takes the passkeys of a version 1 installation over once there
// are users, and makes the random values that are not there yet.
func (f *usersFile) complete() {
	f.Version = usersVersion
	if f.old != nil {
		f.PRFSalt = f.old.PRFSalt
	}
	if f.PRFSalt == nil {
		f.PRFSalt = randomBytes(secretLen)
	}
	if f.DecoyKey == nil {
		f.DecoyKey = randomBytes(secretLen)
	}
	for i := range f.Users {
		u := &f.Users[i]
		if f.old != nil {
			u.Handle = f.old.Handles[u.ID]
			u.Keys = nil
			for _, k := range f.old.Passkeys {
				if k.User == u.ID {
					u.Keys = append(u.Keys, k)
				}
			}
		}
		if u.Handle == nil {
			u.Handle = randomBytes(handleLen)
		}
		for j := range u.Keys {
			u.Keys[j].User = u.ID
		}
	}
	if len(f.Users) > 0 {
		f.old = nil
	}
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func (f *usersFile) valid() error {
	if len(f.PRFSalt) != secretLen || len(f.DecoyKey) != secretLen {
		return errors.New("invalid prf_salt or decoy_key")
	}
	return validUsers(f.Users)
}

// validUsers checks what must hold for all users together: exactly one is
// the administrator, no two have the same name, and every key signs one of
// them in.
func validUsers(list []User) error {
	ids, names, creds, admins := map[string]bool{}, map[string]bool{}, map[string]bool{}, 0
	for i := range list {
		u := &list[i]
		name, ok := ValidUsername(u.Username)
		switch {
		case !ok || name != u.Username:
			return fmt.Errorf("invalid username %q", u.Username)
		case u.ID == "" || ids[u.ID]:
			return fmt.Errorf("user %q: missing or duplicate id", u.Username)
		case names[foldName(name)]:
			return fmt.Errorf("two users are called %q", u.Username)
		case u.Role != Administrator && u.Role != Manager || (u.Role == Administrator) != (u.ID == AdministratorID):
			return fmt.Errorf("user %q: invalid role %q", u.Username, u.Role)
		case u.PasswordHash != "" && !ValidHash(u.PasswordHash):
			return fmt.Errorf("user %q: invalid password_hash", u.Username)
		case u.Admin() && u.Logins() == 0:
			return errors.New("the administrator has neither a password nor a passkey or security key")
		case len(u.Handle) != handleLen:
			return fmt.Errorf("user %q: invalid user_handle", u.Username)
		case u.BackupCode != nil && (u.BackupCode.ID == "" || u.BackupCode.Hash == ""):
			return fmt.Errorf("user %q: invalid backup_code", u.Username)
		case u.Admin() && u.Disabled:
			return fmt.Errorf("user %q: the administrator cannot be disabled", u.Username)
		}
		for j := range u.Keys {
			k := &u.Keys[j]
			k.User = u.ID // not in the file
			if k.ID == "" || len(k.CredentialID) == 0 || len(k.PublicKey) == 0 || creds[string(k.CredentialID)] {
				return fmt.Errorf("user %q: passkey %d is incomplete or there twice", u.Username, j+1)
			}
			creds[string(k.CredentialID)] = true
		}
		if u.Admin() {
			admins++
		}
		ids[u.ID], names[foldName(name)] = true, true
	}
	if admins != 1 {
		return fmt.Errorf("%d administrators; there must be exactly one", admins)
	}
	return nil
}

// foldName is what two usernames that count as the same have in common.
func foldName(name string) string { return strings.ToLower(strings.ToUpper(name)) }

// Path returns the users' file.
func (s *UserStore) Path() string { return s.path }

// Exists reports whether there is an administrator.
func (s *UserStore) Exists() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.f.Users) > 0
}

// Admin returns the administrator, an empty user when there is none.
func (s *UserStore) Admin() User {
	u, _ := s.ByID(AdministratorID)
	return u
}

// List returns all users: the administrator, then the others by name.
func (s *UserStore) List() []User {
	s.mu.Lock()
	out := slices.Clone(s.f.Users)
	s.mu.Unlock()
	slices.SortFunc(out, func(a, b User) int {
		if a.Admin() != b.Admin() {
			if a.Admin() {
				return -1
			}
			return 1
		}
		return cmp.Compare(foldName(a.Username), foldName(b.Username))
	})
	return out
}

// ByID returns the user with this ID.
func (s *UserStore) ByID(id string) (User, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i := indexUser(s.f.Users, id); i >= 0 {
		return s.f.Users[i], true
	}
	return User{}, false
}

func indexUser(list []User, id string) int {
	return slices.IndexFunc(list, func(u User) bool { return u.ID == id })
}

// CreateAdmin saves a new administrator; it is an error if there is one.
func (s *UserStore) CreateAdmin(username, passwordHash string, passwordSet time.Time) error {
	return s.change(func(list []User) ([]User, error) {
		if len(list) > 0 {
			return nil, errors.New("there is an administrator already")
		}
		return []User{{ID: AdministratorID, Role: Administrator, Username: username, PasswordHash: passwordHash,
			Created: time.Now().UTC(), PasswordSet: passwordSet, Handle: randomBytes(handleLen)}}, nil
	})
}

// Add creates a manager, who sets up how they sign in with the one-time
// link of the returned token.
func (s *UserStore) Add(username string) (u User, token string, err error) {
	u = User{ID: NewID()[:22], Role: Manager, Username: username, Created: time.Now().UTC(), Handle: randomBytes(handleLen)}
	token = u.invite()
	err = s.change(func(list []User) ([]User, error) {
		if len(list) == 0 {
			return nil, errors.New("there is no administrator")
		}
		if len(list) >= MaxUsers {
			return nil, ErrTooManyUsers
		}
		return append(list, u), nil
	})
	return u, token, err
}

// Remove deletes a manager with everything they sign in with.
func (s *UserStore) Remove(id string) error {
	return s.change(func(list []User) ([]User, error) {
		i := indexUser(list, id)
		if i < 0 {
			return nil, ErrNoUser
		}
		if list[i].Admin() {
			return nil, ErrAdministrator
		}
		return slices.Delete(list, i, i+1), nil
	})
}

// SetUsername changes the name a user signs in with.
func (s *UserStore) SetUsername(id, name string) error {
	return s.update(id, func(u *User) error { u.Username = name; return nil })
}

// SetPasswordHash changes a user's password. A one-time link ends.
func (s *UserStore) SetPasswordHash(id, hash string) error {
	return s.update(id, func(u *User) error { u.setPassword(hash); return nil })
}

func (u *User) setPassword(hash string) {
	u.PasswordHash, u.PasswordSet, u.PasswordUsed = hash, time.Now().UTC(), time.Time{}
	u.InviteHash, u.InviteUntil = "", time.Time{}
}

// RemovePassword takes a user's password away; they sign in with their
// passkeys and security keys.
func (s *UserStore) RemovePassword(id string) error {
	return s.update(id, func(u *User) error {
		if u.PasswordHash != "" && u.Logins() <= 1 {
			return ErrLastLogin
		}
		u.PasswordHash, u.PasswordSet, u.PasswordUsed = "", time.Time{}, time.Time{}
		return nil
	})
}

// clear takes everything away that the user signs in with.
func (u *User) clear() {
	u.PasswordHash, u.PasswordSet, u.PasswordUsed = "", time.Time{}, time.Time{}
	u.Keys, u.BackupCode = nil, nil
	u.InviteHash, u.InviteUntil = "", time.Time{}
}

// replace makes m the only thing the user signs in with.
func (u *User) replace(m NewLogin) error {
	u.clear()
	if m.Key == nil {
		if !ValidHash(m.PasswordHash) {
			return errors.New("invalid password hash")
		}
		u.setPassword(m.PasswordHash)
		return nil
	}
	k, err := newKey(*m.Key)
	if err != nil {
		return err
	}
	k.User, u.Keys = u.ID, []Passkey{k}
	return nil
}

// newBackupCode gives the user a new backup code and returns it for
// display. Only its hash is stored.
func (u *User) newBackupCode() string {
	secret, display := vault.NewBackupCode()
	defer clear(secret)
	u.BackupCode = &BackupCode{ID: NewID()[:22], Hash: backupHash(secret), Created: time.Now().UTC()}
	return display
}

func backupHash(secret []byte) string {
	h := sha256.New()
	h.Write([]byte("backup code of an account\x00"))
	h.Write(secret)
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

// NewBackupCode gives a user a backup code in place of the one they have,
// and returns it for display.
func (s *UserStore) NewBackupCode(id string) (code string, err error) {
	err = s.update(id, func(u *User) error { code = u.newBackupCode(); return nil })
	return code, err
}

// RemoveBackupCode deletes a user's backup code.
func (s *UserStore) RemoveBackupCode(id string) error {
	return s.update(id, func(u *User) error { u.BackupCode = nil; return nil })
}

// CheckBackupCode looks up a username, in any case, and checks the backup
// code. It stays valid: Restore uses it up.
func (s *UserStore) CheckBackupCode(username, code string) (u User, nameOK, codeOK bool) {
	u, nameOK = s.byName(username)
	secret, err := vault.ParseBackupCode(code)
	if err != nil {
		return u, nameOK, false
	}
	defer clear(secret)
	have := backupHash(nil) // no code is empty
	if u.BackupCode != nil {
		have = u.BackupCode.Hash
	}
	return u, nameOK, subtle.ConstantTimeCompare([]byte(backupHash(secret)), []byte(have)) == 1
}

// Restore gives a user who signed in with the backup code codeID a new way
// to sign in, m, in place of every other, and a new backup code. That is
// one step: either all of it is stored, or nothing changes and the code
// still works. It returns the user as they were and the new code.
// ErrBackupCode means that the code was replaced or removed since.
func (s *UserStore) Restore(id, codeID string, m NewLogin) (before, after User, code string, err error) {
	err = s.update(id, func(u *User) error {
		if u.BackupCode == nil || codeID == "" || u.BackupCode.ID != codeID || u.Disabled {
			return ErrBackupCode
		}
		before = *u
		if err := u.replace(m); err != nil {
			return err
		}
		code, after = u.newBackupCode(), *u
		return nil
	})
	return before, after, code, err
}

// SetDisabled deactivates a manager, or activates one again.
func (s *UserStore) SetDisabled(id string, disabled bool) error {
	return s.update(id, func(u *User) error {
		if u.Admin() {
			return ErrAdministrator
		}
		u.Disabled = disabled
		return nil
	})
}

// SignedIn records that a user signed in now, with the password or not.
func (s *UserStore) SignedIn(id string, password bool) error {
	return s.update(id, func(u *User) error {
		u.LastLogin = time.Now().UTC()
		if password {
			u.PasswordUsed = u.LastLogin
		}
		return nil
	})
}

// invite makes a one-time link's token. Like a session's, it is not
// stored, only its hash.
func (u *User) invite() string {
	token := NewID()
	u.InviteHash, u.InviteUntil = inviteHash(token), time.Now().Add(InviteFor).UTC()
	return token
}

func inviteHash(token string) string {
	h := sha256.Sum256([]byte("one-time link\x00" + token))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// Reset takes everything away that a manager signs in with, the backup
// code included, and returns the token of a new one-time link, with which
// they set up something new. An earlier link ends.
func (s *UserStore) Reset(id string) (token string, until time.Time, err error) {
	err = s.update(id, func(u *User) error {
		if u.Admin() {
			return ErrAdministrator
		}
		u.clear()
		token, until = u.invite(), u.InviteUntil
		return nil
	})
	return token, until, err
}

// ByInvite returns the user whose one-time link has this token.
func (s *UserStore) ByInvite(token string) (User, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i := indexInvite(s.f.Users, token); i >= 0 {
		return s.f.Users[i], true
	}
	return User{}, false
}

func indexInvite(list []User, token string) int {
	h := inviteHash(token)
	return slices.IndexFunc(list, func(u User) bool { return u.Invited() && !u.Disabled && u.InviteHash == h })
}

// Redeem makes m what a user signs in with, who came with the one-time
// link whose InviteHash is hash, and ends the link: it works once, also when
// two requests come together.
func (s *UserStore) Redeem(id, hash string, m NewLogin) (after User, err error) {
	err = s.update(id, func(u *User) error {
		if !u.Invited() || u.Disabled || hash == "" || u.InviteHash != hash {
			return ErrInvite
		}
		if err := u.replace(m); err != nil {
			return err
		}
		after = *u
		return nil
	})
	return after, err
}

func (s *UserStore) update(id string, f func(*User) error) error {
	return s.change(func(list []User) ([]User, error) {
		i := indexUser(list, id)
		if i < 0 {
			return nil, ErrNoUser
		}
		return list, f(&list[i])
	})
}

// LocalUsers returns the store of the desktop app, where nobody signs in:
// name, who uses the computer, is the administrator. It is not kept in a
// file.
func LocalUsers(name string) *UserStore {
	name, ok := ValidUsername(name)
	if !ok {
		name = DefaultUsername
	}
	return &UserStore{f: usersFile{Version: usersVersion, Users: []User{{ID: AdministratorID, Username: name,
		Role: Administrator, Created: time.Now()}}}}
}

// change changes the users as they are in the file now: "openkca setup" may
// have written it while the server was running.
func (s *UserStore) change(f func([]User) ([]User, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	file, upgrade, err := s.load()
	if err != nil {
		return err
	}
	list, err := f(file.Users)
	if err != nil {
		return err
	}
	names := map[string]bool{}
	for i := range list {
		name, ok := ValidUsername(list[i].Username)
		if !ok {
			return ErrUsername
		}
		if names[foldName(name)] {
			return ErrUsernameTaken
		}
		list[i].Username, names[foldName(name)] = name, true
	}
	file.Users = list
	if file.old != nil {
		file.complete()
	}
	if err := file.valid(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(&file, "", "  ")
	if err != nil {
		return err
	}
	if err := writeStateFile(s.path, append(b, '\n')); err != nil {
		return err
	}
	if upgrade {
		// The passkeys are in this file now. The old one is not read
		// again, whether or not it can be renamed.
		old := filepath.Join(filepath.Dir(s.path), oldPasskeysFile)
		os.Rename(old, old+".old")
	}
	s.f = file
	return nil
}

// noPassword is a hash no password has. Checking against it takes as long
// as against a real one.
var noPassword = encodeHash(make([]byte, 16), make([]byte, argonKeyLen))

// Check looks up a username, in any case, and verifies the password. A
// password is hashed also when there is no such user or they have none, so
// that the time it takes does not tell. Whether the user may sign in
// (Disabled) is for the caller to check.
func (s *UserStore) Check(username string, pw []byte) (u User, nameOK, passwordOK bool) {
	u, nameOK = s.byName(username)
	passwordOK = CheckPassword(cmp.Or(u.PasswordHash, noPassword), pw)
	return u, nameOK, nameOK && passwordOK
}

// byName returns the user with this name, in any case.
func (s *UserStore) byName(username string) (User, bool) {
	name, valid := ValidUsername(username)
	s.mu.Lock()
	defer s.mu.Unlock()
	if i := slices.IndexFunc(s.f.Users, func(u User) bool { return foldName(u.Username) == foldName(name) }); valid && i >= 0 {
		return s.f.Users[i], true
	}
	return User{}, false
}

// writeStateFile writes a private file of the state folder. "openkca
// setup" may do so as root for a service with a user of its own: what is
// new belongs to the owner of the folder it is in.
func writeStateFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := makeStateDir(dir); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = ownAsFolder(tmp.Name())
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func makeStateDir(dir string) error {
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := makeStateDir(filepath.Dir(dir)); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	return ownAsFolder(dir)
}
