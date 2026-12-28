package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/vault"
	"github.com/mailsvb/openkca/internal/xcaimport"
)

var (
	// ErrExists means a database of that name already exists.
	ErrExists = errors.New("a database with this name already exists")
	// ErrBadName means the name does not match [A-Za-z0-9._-]{1,64}.
	ErrBadName = errors.New("invalid database name")
	// ErrTooLarge means an upload exceeded the size limit.
	ErrTooLarge = errors.New("upload too large")
)

// RejectedError reports why an uploaded file was not stored.
type RejectedError struct {
	Status Status
	Detail string
}

func (e *RejectedError) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("file refused: %s (%s)", e.Status, e.Detail)
	}
	return "file refused: " + string(e.Status)
}

// tempFile creates a hidden temporary file in the data folder, so that the
// final rename is atomic and the scan never lists a half-written database.
func (s *Store) tempFile(kind string) (*os.File, error) {
	return os.CreateTemp(s.Dir, ".tmp-"+kind+"-*")
}

// place moves tmp to file in the data folder without overwriting an
// existing file: link fails if the target exists, which closes the race
// between check and rename.
func (s *Store) place(tmp, file string) error {
	if err := os.Link(tmp, filepath.Join(s.Dir, file)); err != nil {
		if errors.Is(err, os.ErrExist) {
			return ErrExists
		}
		return err
	}
	return os.Remove(tmp)
}

// placeUnique places tmp as base+ext, or base-1+ext, base-2+ext, … when
// taken, and returns the base name used. An OpenKCA database name is free
// only when neither name.okca nor name.xdb exists, except for the file
// ignore (the .xdb being imported).
func (s *Store) placeUnique(tmp, base, ext, ignore string) (string, error) {
	for i := 0; i < 1000; i++ {
		name := base
		if i > 0 {
			name = base + "-" + strconv.Itoa(i)
		}
		if s.isConfigured(name) {
			continue // a configured database in a subfolder has this name
		}
		other := ExtXCA
		if ext == ExtXCA {
			other = ExtOKCA
		}
		if p := filepath.Join(s.Dir, name+other); p != ignore {
			if _, err := os.Lstat(p); err == nil {
				continue
			}
		}
		err := s.place(tmp, name+ext)
		if err == nil {
			return name, nil
		}
		if !errors.Is(err, ErrExists) {
			return "", err
		}
	}
	return "", ErrExists
}

// MinPasswordLen is the shortest database password accepted for new
// databases and password changes.
const MinPasswordLen = 8

// ErrShortPassword means a database password is shorter than MinPasswordLen.
var ErrShortPassword = fmt.Errorf("the database password must have at least %d characters", MinPasswordLen)

// Create writes a new, empty database protected by password with the
// Argon2id cost p.
func (s *Store) Create(ctx context.Context, name string, password []byte, p vault.Params) error {
	if !ValidName(name) {
		return ErrBadName
	}
	if len(password) < MinPasswordLen {
		return ErrShortPassword
	}
	if s.isConfigured(name) {
		return ErrExists
	}
	for _, ext := range []string{ExtOKCA, ExtXCA} {
		if _, err := os.Lstat(filepath.Join(s.Dir, name+ext)); err == nil {
			return ErrExists
		}
	}
	kr := vault.NewKeyring(p)
	defer kr.Wipe()
	method, err := xcaimport.PasswordMethod(kr, password, p)
	if err != nil {
		return err
	}
	f, err := s.tempFile("create")
	if err != nil {
		return err
	}
	tmp := f.Name()
	f.Close()
	defer os.Remove(tmp)
	sqldb, err := sql.Open("sqlite", dsn(tmp, false))
	if err != nil {
		return err
	}
	err = db.Create(ctx, sqldb, map[string]string{db.SettingArgon2id: vault.FormatCost(p)}, []db.UnlockMethod{method}, func(tx *db.Tx) error {
		return tx.Audit(ctx, "database.create", 0, "")
	})
	if cerr := sqldb.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		return err
	}
	return s.place(tmp, name+ExtOKCA)
}

// SanitizeName turns an uploaded file name into a valid database name.
func SanitizeName(filename string) string {
	base := filepath.Base(strings.ReplaceAll(filename, "\\", "/"))
	base = strings.TrimSuffix(base, filepath.Ext(base))
	for trimmed := true; trimmed; {
		trimmed = false
		lower := strings.ToLower(base)
		for _, ext := range []string{ExtOKCA, ExtXCA} {
			if strings.HasSuffix(lower, ext) {
				base = base[:len(base)-len(ext)]
				trimmed = true
				break
			}
		}
	}
	var b strings.Builder
	for _, r := range base {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	name := strings.TrimLeft(b.String(), ".")
	if len(name) > 60 { // room for a -N suffix
		name = name[:60]
	}
	if name == "" || strings.Trim(name, "_") == "" {
		name = "imported"
	}
	return name
}

// Upload stores an uploaded database after validating it: an OpenKCA database
// as name.okca, an XCA database as name.xdb, to be imported at its first
// login. It returns the name it is listed under (with -1, -2, … appended on
// collision, and .xdb for an XCA file).
func (s *Store) Upload(ctx context.Context, filename string, r io.Reader, maxSize int64) (string, error) {
	f, err := s.tempFile("import")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	n, err := io.Copy(f, io.LimitReader(r, maxSize+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", err
	}
	if n > maxSize {
		return "", ErrTooLarge
	}
	st, xca, _, detail := Classify(ctx, tmp, xcaimport.FullCheck)
	if !st.Openable() {
		return "", &RejectedError{Status: st, Detail: detail}
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		return "", err
	}
	ext := ExtOKCA
	if xca {
		ext = ExtXCA
	}
	name, err := s.placeUnique(tmp, SanitizeName(filename), ext, "")
	if err != nil {
		return "", err
	}
	if xca {
		name += ExtXCA
	}
	return name, nil
}
