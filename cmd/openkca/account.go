package main

import (
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/mailsvb/openkca/internal/auth"
	"github.com/mailsvb/openkca/internal/config"
)

// admin is how the main administrator signs in: what the account says, or,
// before there is one, the server password of a configuration from before
// 0.26 under the default username.
type admin struct {
	username string
	hash     string // "": there is no password yet
}

// currentAdmin returns the administrator of the account store, else the one
// the configuration's old password_hash stands for.
func currentAdmin(accounts *auth.UserStore, passwordHash string) admin {
	if accounts.Exists() {
		a := accounts.Admin()
		return admin{a.Username, a.PasswordHash}
	}
	return admin{auth.DefaultUsername, passwordHash}
}

// openAccount opens the administrator's account of a configuration. The
// server password of an installation from before 0.26 becomes the password
// of the administrator "admin", once, and leaves the configuration file.
func openAccount(cfg *config.Config, log *slog.Logger) (*auth.UserStore, error) {
	accounts, err := auth.OpenUsers(cfg.General.DataDir)
	if err != nil {
		return nil, fmt.Errorf("the administrator's account: %w", err)
	}
	h := cfg.General.PasswordHash
	switch {
	case h == "" && accounts.Exists():
		return accounts, nil
	case h == "":
		return nil, errors.New("there is no administrator account; run \"openkca setup --config " + cfg.File + "\" in a terminal")
	case !accounts.Exists():
		if !auth.ValidHash(h) {
			return nil, errors.New("general.password_hash is not a password hash; run \"openkca setup --config " + cfg.File + "\" in a terminal")
		}
		if err := accounts.CreateAdmin(auth.DefaultUsername, h, time.Time{}); err != nil {
			return nil, fmt.Errorf("the administrator's account: %w", err)
		}
		log.Info("the server password is now the password of the administrator account; sign in with this username",
			"username", auth.DefaultUsername, "file", accounts.Path())
	case accounts.Admin().PasswordHash != h:
		// Left alone: someone may have put it there to change the password.
		log.Warn("general.password_hash is no longer used and ignored: change the password on the Profile page or with \"openkca setup\", and remove the line",
			"file", cfg.File)
		return accounts, nil
	}
	if err := dropPasswordHash(cfg.File); err != nil {
		log.Warn("general.password_hash is no longer used; remove the line", "file", cfg.File, "err", err)
	} else {
		log.Info("removed general.password_hash from the configuration", "file", cfg.File)
	}
	return accounts, nil
}

// dropPasswordHash removes general.password_hash from a configuration file.
func dropPasswordHash(file string) error {
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	if b, err = withoutPasswordHash(b, filepath.Dir(file)); err != nil {
		return err
	}
	return config.WriteFile(file, b, false)
}

// withoutPasswordHash removes general.password_hash from the text of a
// configuration in dir and checks what is left.
func withoutPasswordHash(b []byte, dir string) ([]byte, error) {
	b, err := config.RemovePasswordHash(b)
	if err != nil {
		return nil, err
	}
	c, err := config.Parse(b, dir)
	if err != nil {
		return nil, fmt.Errorf("without general.password_hash the configuration would not be valid: %w", err)
	}
	if c.General.PasswordHash != "" {
		return nil, errors.New("general.password_hash cannot be removed; remove it by hand")
	}
	return b, nil
}

// setPassword sets a new password for the administrator, for one who
// forgot it: the last step of setup alone.
func setPassword(args []string) error {
	path, err := configPath(flag.NewFlagSet("set-password", flag.ExitOnError), args)
	if err != nil {
		return err
	}
	if path, err = filepath.Abs(path); err != nil {
		return err
	}
	cur, err := loadCurrent(path)
	if err != nil {
		return err
	}
	if cur.b == nil {
		return fmt.Errorf("there is no configuration file %s; run \"openkca setup\" first", path)
	}
	pw, err := newPassword(fmt.Sprintf("New password for %s: ", cur.admin.username), false)
	if err != nil {
		return err
	}
	defer clear(pw)
	if _, err := writeSettings(cur, cur.values, admin{cur.admin.username, auth.HashPassword(pw)}); err != nil {
		return err
	}
	return afterSetup(path, !stdinIsTerminal())
}
