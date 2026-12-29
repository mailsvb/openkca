package auth

import (
	"cmp"
	"crypto/sha256"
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
)

// UsersFile is the file in the state folder that holds who can sign in to
// the server.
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

// User is someone who can sign in to the server.
type User struct {
	ID       string `json:"id"` // names the user in URLs and sessions; never changes
	Username string `json:"username"`
	Role     Role   `json:"role"`
	// PasswordHash is an argon2id hash (HashPassword), "" while the user
	// still has to set a password with a one-time link.
	PasswordHash string    `json:"password_hash,omitempty"`
	Created      time.Time `json:"created"`
	// PasswordSet is when the password was last set, zero when it is from
	// before the account.
	PasswordSet time.Time `json:"password_set,omitzero"`
	LastLogin   time.Time `json:"last_login,omitzero"`
	Disabled    bool      `json:"disabled,omitempty"`
	// InviteHash is the hash of the token of a one-time link, valid until
	// InviteUntil; "" when there is none.
	InviteHash  string    `json:"invite_hash,omitempty"`
	InviteUntil time.Time `json:"invite_until,omitzero"`
}

// Admin reports whether the user is the administrator.
func (u User) Admin() bool { return u.Role == Administrator }

// Invited reports whether the user has a one-time link that still works.
func (u User) Invited() bool { return u.InviteHash != "" && time.Now().Before(u.InviteUntil) }

// Errors of UserStore.
var (
	ErrUsername      = errors.New("invalid username")
	ErrUsernameTaken = errors.New("there is a user with this name already")
	ErrNoUser        = errors.New("there is no such user")
	ErrAdministrator = errors.New("not possible for the administrator")
	ErrTooManyUsers  = errors.New("too many users")
	ErrInvite        = errors.New("the one-time link is not valid")
)

type usersFile struct {
	Users []User `json:"users"`
}

// UserStore keeps the users in a JSON file.
type UserStore struct {
	path string
	mu   sync.Mutex
	list []User // empty: there is not even an administrator yet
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
	list, err := s.load()
	if err != nil {
		return nil, err
	}
	s.list = list
	return s, nil
}

func (s *UserStore) load() ([]User, error) {
	b, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var f usersFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", s.path, err)
	}
	// A file from before there were several users has only the
	// administrator, without ID and role.
	if len(f.Users) == 1 && f.Users[0].ID == "" && f.Users[0].Role == "" {
		f.Users[0].ID, f.Users[0].Role = AdministratorID, Administrator
	}
	if err := validUsers(f.Users); err != nil {
		return nil, fmt.Errorf("%s: %w", s.path, err)
	}
	return f.Users, nil
}

// validUsers checks what must hold for all users together: exactly one is
// the administrator, and no two have the same name.
func validUsers(list []User) error {
	ids, names, admins := map[string]bool{}, map[string]bool{}, 0
	for _, u := range list {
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
		case u.PasswordHash != "" && !ValidHash(u.PasswordHash) || u.PasswordHash == "" && u.Admin():
			return fmt.Errorf("user %q: invalid password_hash", u.Username)
		case u.Admin() && u.Disabled:
			return fmt.Errorf("user %q: the administrator cannot be disabled", u.Username)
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
	return len(s.list) > 0
}

// Admin returns the administrator, an empty user when there is none.
func (s *UserStore) Admin() User {
	u, _ := s.ByID(AdministratorID)
	return u
}

// List returns all users: the administrator, then the others by name.
func (s *UserStore) List() []User {
	s.mu.Lock()
	out := slices.Clone(s.list)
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
	if i := indexUser(s.list, id); i >= 0 {
		return s.list[i], true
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
			Created: time.Now().UTC(), PasswordSet: passwordSet}}, nil
	})
}

// Add creates a manager, who sets a password with the one-time link of the
// returned token.
func (s *UserStore) Add(username string) (u User, token string, err error) {
	u = User{ID: NewID()[:22], Role: Manager, Username: username, Created: time.Now().UTC()}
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

// Remove deletes a manager.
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
	u.PasswordHash, u.PasswordSet = hash, time.Now().UTC()
	u.InviteHash, u.InviteUntil = "", time.Time{}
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

// SignedIn records that a user signed in now.
func (s *UserStore) SignedIn(id string) error {
	return s.update(id, func(u *User) error { u.LastLogin = time.Now().UTC(); return nil })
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

// Invite takes a manager's password away and returns the token of a new
// one-time link, with which they set another. An earlier link ends.
func (s *UserStore) Invite(id string) (token string, until time.Time, err error) {
	err = s.update(id, func(u *User) error {
		if u.Admin() {
			return ErrAdministrator
		}
		u.PasswordHash, u.PasswordSet = "", time.Time{}
		token, until = u.invite(), u.InviteUntil
		return nil
	})
	return token, until, err
}

// ByInvite returns the user whose one-time link has this token.
func (s *UserStore) ByInvite(token string) (User, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i := indexInvite(s.list, token); i >= 0 {
		return s.list[i], true
	}
	return User{}, false
}

func indexInvite(list []User, token string) int {
	h := inviteHash(token)
	return slices.IndexFunc(list, func(u User) bool { return u.Invited() && !u.Disabled && u.InviteHash == h })
}

// Redeem sets the password of the user whose one-time link has this token
// and ends the link: it works once, also when two requests come together.
func (s *UserStore) Redeem(token, passwordHash string) (User, error) {
	var out User
	err := s.change(func(list []User) ([]User, error) {
		i := indexInvite(list, token)
		if i < 0 {
			return nil, ErrInvite
		}
		list[i].setPassword(passwordHash)
		out = list[i]
		return list, nil
	})
	return out, err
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

// change changes the users as they are in the file now: "openkca setup" may
// have written it while the server was running.
func (s *UserStore) change(f func([]User) ([]User, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	list, err := s.load()
	if err != nil {
		return err
	}
	if list, err = f(list); err != nil {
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
	if err := validUsers(list); err != nil {
		return err
	}
	b, err := json.MarshalIndent(usersFile{Users: list}, "", "  ")
	if err != nil {
		return err
	}
	if err := writeStateFile(s.path, append(b, '\n')); err != nil {
		return err
	}
	s.list = list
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
	name, valid := ValidUsername(username)
	s.mu.Lock()
	i := slices.IndexFunc(s.list, func(u User) bool { return foldName(u.Username) == foldName(name) })
	if valid && i >= 0 {
		u, nameOK = s.list[i], true
	}
	s.mu.Unlock()
	passwordOK = CheckPassword(cmp.Or(u.PasswordHash, noPassword), pw)
	return u, nameOK, nameOK && passwordOK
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
