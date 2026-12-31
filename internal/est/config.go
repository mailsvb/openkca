// Package est is the configuration of an EST (RFC 7030) connector; package
// estserver serves it.
//
// The package may import store; store must never import est.
package est

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/mailsvb/openkca/internal/issuance"
)

// Version is the config format this package writes. Version 1 had no
// backdating.
const Version = 2

// Config is an EST connector's configuration, stored as versioned JSON in
// connectors.config.
type Config struct {
	Version int  `json:"version"`
	Auth    Auth `json:"auth"`
	issuance.Rules
}

// Auth is how clients authenticate.
type Auth struct {
	User     string `json:"user"`
	PassHash string `json:"pass_hash"` // auth.HashPassword (Argon2id)
	Reenroll bool   `json:"reenroll"`  // accept the current certificate for simplereenroll
}

// Default is a new connector's configuration: the default rules, and
// re-enrollment with the current certificate.
func Default() Config {
	return Config{Version: Version, Auth: Auth{Reenroll: true}, Rules: issuance.Default()}
}

// Parse reads a stored config; one of version 1 gets the default backdating.
func Parse(b []byte) (Config, error) {
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return Config{}, fmt.Errorf("est: config: %w", err)
	}
	if c.Version == 1 {
		c.Version, c.Backdate = Version, issuance.DefaultBackdate
	}
	if c.Version != Version {
		return Config{}, fmt.Errorf("est: config version %d is not supported", c.Version)
	}
	return c, nil
}

// Marshal encodes the config for storage, as the current version.
func (c Config) Marshal() ([]byte, error) {
	c.Version = Version
	return json.Marshal(c)
}

// Validate returns the reasons the config is unusable; none means it can
// serve requests.
func (c Config) Validate() []string {
	var r []string
	if c.Version != Version {
		r = append(r, fmt.Sprintf("config version %d is not supported", c.Version))
	}
	if strings.TrimSpace(c.Auth.User) == "" {
		r = append(r, "no user name is set")
	}
	if c.Auth.PassHash == "" {
		r = append(r, "no password is set")
	}
	return append(r, c.Rules.Validate()...)
}
