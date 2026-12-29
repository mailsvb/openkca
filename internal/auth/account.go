package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// AccountFile is the file in the state folder that holds who can sign in
// to the server: for now only the main administrator.
const AccountFile = "server-users.json"

// DefaultUsername is the administrator's name unless another one is chosen,
// and the one an installation from before the account gets.
const DefaultUsername = "admin"

// MaxUsername is the longest username, in characters.
const MaxUsername = 64

// MinPassword is the shortest password of the administrator, in bytes.
const MinPassword = 8

// Account is the main administrator.
type Account struct {
	Username     string    `json:"username"`
	PasswordHash string    `json:"password_hash"` // argon2id, see HashPassword
	Created      time.Time `json:"created"`
	// PasswordSet is when the password was last set, zero when it is from
	// before the account.
	PasswordSet time.Time `json:"password_set,omitzero"`
}

type accountFile struct {
	Users []Account `json:"users"`
}

// AccountStore keeps the administrator's account in a JSON file.
type AccountStore struct {
	path string
	mu   sync.Mutex
	a    *Account // nil: there is none yet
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

// OpenAccount loads the account from data/.openkca/server-users.json. A
// missing file means that there is none yet; one that cannot be read or is
// not complete is an error, so that nobody can take the server over by
// damaging it.
func OpenAccount(dataDir string) (*AccountStore, error) {
	s := &AccountStore{path: filepath.Join(dataDir, StateDir, AccountFile)}
	a, err := s.load()
	if err != nil {
		return nil, err
	}
	s.a = a
	return s, nil
}

func (s *AccountStore) load() (*Account, error) {
	b, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var f accountFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", s.path, err)
	}
	if len(f.Users) != 1 {
		return nil, fmt.Errorf("%s: %d users; there must be exactly one, the administrator", s.path, len(f.Users))
	}
	a := &f.Users[0]
	if name, ok := ValidUsername(a.Username); !ok || name != a.Username {
		return nil, fmt.Errorf("%s: invalid username %q", s.path, a.Username)
	}
	if !ValidHash(a.PasswordHash) {
		return nil, fmt.Errorf("%s: invalid password_hash", s.path)
	}
	return a, nil
}

// Path returns the account's file.
func (s *AccountStore) Path() string { return s.path }

// Exists reports whether there is an account.
func (s *AccountStore) Exists() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.a != nil
}

// Get returns a copy of the account, an empty one when there is none.
func (s *AccountStore) Get() Account {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.a == nil {
		return Account{}
	}
	return *s.a
}

// Create saves a new account, in place of the one there may be.
func (s *AccountStore) Create(username, passwordHash string, passwordSet time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.save(Account{Username: username, PasswordHash: passwordHash, Created: time.Now().UTC(), PasswordSet: passwordSet})
}

// SetUsername changes the name to sign in with.
func (s *AccountStore) SetUsername(name string) error {
	return s.update(func(a *Account) { a.Username = name })
}

// SetPasswordHash changes the password.
func (s *AccountStore) SetPasswordHash(hash string) error {
	return s.update(func(a *Account) { a.PasswordHash, a.PasswordSet = hash, time.Now().UTC() })
}

// update changes the account as it is in the file now: "openkca setup" may
// have written it while the server was running.
func (s *AccountStore) update(f func(*Account)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.load()
	if err != nil {
		return err
	}
	if a == nil {
		return errors.New("there is no administrator account")
	}
	f(a)
	return s.save(*a)
}

func (s *AccountStore) save(a Account) error {
	name, ok := ValidUsername(a.Username)
	if !ok {
		return errors.New("invalid username")
	}
	a.Username = name
	if !ValidHash(a.PasswordHash) {
		return errors.New("invalid password hash")
	}
	b, err := json.MarshalIndent(accountFile{Users: []Account{a}}, "", "  ")
	if err != nil {
		return err
	}
	if err := writeStateFile(s.path, append(b, '\n')); err != nil {
		return err
	}
	s.a = &a
	return nil
}

// Check verifies a username, in any case, and a password. The password is
// hashed also when the name is wrong, so that the time it takes does not
// tell which of them it was.
func (s *AccountStore) Check(username string, pw []byte) (nameOK, passwordOK bool) {
	a := s.Get()
	name, valid := ValidUsername(username)
	return valid && a.Username != "" && strings.EqualFold(name, a.Username), CheckPassword(a.PasswordHash, pw)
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
