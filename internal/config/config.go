// Package config reads OpenKCA's YAML configuration file: the server's
// settings (formerly command line options) and the databases OpenKCA keeps
// open.
//
//	general:
//	  listen: ":9080"
//	  https: false                  # true: OpenKCA serves HTTPS itself
//	  tls_cert: ""                  # PEM or PKCS#12; empty = self-issued certificate
//	  tls_key: ""                   # PEM; not needed with a PKCS#12 file
//	  tls_ca: ""                    # CA certificates to send along
//	  tls_cert_pw: ""               # passwords; also tls_key_pw and tls_ca_pw, each also as _pw_file
//	  tls_pqc_cert: ""              # the same with an ML-DSA certificate: tls_pqc_key, ...
//	  trusted_proxies: []           # proxies whose X-Forwarded-For counts
//	  idle_timeout: 30m
//	  max_session: 12h              # a login lasts no longer than this
//	  device_bound_sessions: true   # tie logins to their device, in browsers that can
//	  max_upload_mb: 256
//	  webauthn:                     # optional: security keys and passkeys
//	    rp_id: ca.example.org       # the host name users open OpenKCA with
//	    rp_name: OpenKCA            # optional, shown by the authenticator
//	    open_databases: true        # a server passkey opens its databases at the login
//	    origins:                    # optional; default https://<rp_id>[:port]
//	      - https://ca.example.org:9443
//	crl:
//	  listen: ":9081"               # plain HTTP for CRLs and CA certificates; "" = off
//	  base_urls:                    # offered as CDP/AIA in new certificates
//	    - http://pki.example.org
//	est:
//	  listen: ""                    # optional, e.g. ":9443": HTTPS for EST only, asks for client certificates
//	  client_cert_header: ""        # e.g. X-SSL-Client-Cert: client certificate from a trusted proxy
//	acme:
//	  base_url: ""                  # e.g. https://ca.example.org: the address ACME clients use; "" = the request's host
//	audit:
//	  syslog: ""                    # e.g. tls://syslog.example.org: a copy of every audit event
//	  syslog_ca: ""                 # PEM; what a TLS syslog server's certificate is checked against
//	databases:
//	  - name: Home Lab CA           # shown in the web UI
//	    type: file
//	    path: homelab.okca           # relative to the data folder
//	    password: "…"               # optional: open in the background
//	    password_file: ""           # the same from a file, instead of password
//
// The data folder is always data/ next to the configuration file.
//
// A database with a password is opened when OpenKCA starts and stays open
// with its keys unlocked, so that OpenKCA can do CA work on its own. The
// password is either a background secret, which the web UI's Background
// unlock method generates and writes (SetDatabasePassword), or one of the
// database's passwords typed in by hand. Users still log into it with one
// of its unlock methods in the web UI. A database without a password is
// only listed under its name.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/mailsvb/openkca/internal/audit"
)

// FileName is the configuration file looked for next to the executable.
const FileName = "config.yaml"

// packagedPath is the configuration file of a package (rpm, MSI), set at
// build time; $VAR and ${VAR} in it are expanded:
//
//	-ldflags "-X github.com/mailsvb/openkca/internal/config.packagedPath=/var/lib/openkca/config.yaml"
var packagedPath string

// Defaults of the general section.
const (
	DefaultListen      = ":9080"
	DefaultIdleTimeout = 30 * time.Minute
	DefaultMaxSession  = 12 * time.Hour
	DefaultMaxUploadMB = 256
)

// DataDirName is the data folder next to the configuration file: the
// databases, the self-issued TLS certificate and the backups.
const DataDirName = "data"

// TypeFile is the only database type: a .okca file in the data folder.
const TypeFile = "file"

// DefaultCRLListen is the address of the plain HTTP publication server.
const DefaultCRLListen = ":9081"

// CRL configures the publication of CRLs and CA certificates.
type CRL struct {
	// Listen is the address of the plain HTTP server; "" turns it off.
	// Left out, it is DefaultCRLListen.
	Listen *string `yaml:"listen"`
	// BaseURLs are the http:// URLs the server is reachable at, in the
	// order clients should try them; without a trailing slash once parsed.
	BaseURLs []string `yaml:"base_urls"`
}

// ListenAddr returns the publication server's address, "" when off.
func (c CRL) ListenAddr() string {
	if c.Listen == nil {
		return DefaultCRLListen
	}
	return strings.TrimSpace(*c.Listen)
}

// EST configures how EST connectors (RFC 7030) are reached. Connectors
// themselves are set up per database in the web UI and are served at
// /.well-known/est/<label>/ on the web UI's address in any case.
type EST struct {
	// Listen is the address of an extra HTTPS server that serves only EST
	// and asks clients for a certificate (re-enrollment); "" = none. The
	// web UI never asks for one, so browsers show no certificate picker.
	Listen string `yaml:"listen"`
	// ClientCertHeader is the request header a trusted proxy puts the
	// client's certificate in, as URL-encoded PEM (nginx:
	// $ssl_client_escaped_cert); "" = none.
	ClientCertHeader string `yaml:"client_cert_header"`
}

var headerRE = regexp.MustCompile("^[A-Za-z0-9-]+$")

func (e *EST) check() error {
	e.Listen, e.ClientCertHeader = strings.TrimSpace(e.Listen), strings.TrimSpace(e.ClientCertHeader)
	if e.Listen != "" {
		if _, _, err := net.SplitHostPort(e.Listen); err != nil {
			return fmt.Errorf("est.listen: %q is not a host:port address", e.Listen)
		}
	}
	if e.ClientCertHeader != "" && !headerRE.MatchString(e.ClientCertHeader) {
		return fmt.Errorf("est.client_cert_header: %q is not a header name", e.ClientCertHeader)
	}
	return nil
}

// ACME configures how ACME connectors (RFC 8555) are reached. Connectors
// themselves are set up per database in the web UI and are served at
// /acme/<label>/directory on the web UI's address.
type ACME struct {
	// BaseURL is the address clients reach OpenKCA at, without a path. It
	// begins every URL of the ACME servers; "" = https:// and the host of
	// the request.
	BaseURL string `yaml:"base_url"`
}

func (a *ACME) check() error {
	a.BaseURL = strings.TrimSuffix(strings.TrimSpace(a.BaseURL), "/")
	if a.BaseURL == "" {
		return nil
	}
	u, err := url.Parse(a.BaseURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || a.BaseURL != "https://"+u.Host {
		return fmt.Errorf("acme.base_url: %q is not an address like https://ca.example.org", a.BaseURL)
	}
	return nil
}

// Audit configures where the audit logs' events are sent besides the logs
// themselves.
type Audit struct {
	// Syslog is a syslog server: udp://host[:514], tcp://host[:514] or
	// tls://host[:6514]; "" = none.
	Syslog string `yaml:"syslog"`
	// SyslogCA is a PEM file with the certificates a TLS server's
	// certificate is checked against; "" = the system's.
	SyslogCA string `yaml:"syslog_ca"`
}

func (a *Audit) check(base string) error {
	a.Syslog, a.SyslogCA = strings.TrimSpace(a.Syslog), strings.TrimSpace(a.SyslogCA)
	network := ""
	if a.Syslog != "" {
		var err error
		if network, _, err = audit.ParseSyslog(a.Syslog); err != nil {
			return fmt.Errorf("audit.syslog: %w", err)
		}
	}
	if a.SyslogCA != "" {
		if network != "tls" {
			return errors.New("audit.syslog_ca needs a tls:// address in audit.syslog")
		}
		a.SyslogCA = resolve(base, a.SyslogCA)
	}
	return nil
}

// General holds the server settings.
type General struct {
	// DataDir is the data folder, DataDirName next to the configuration
	// file; it cannot be configured.
	DataDir string `yaml:"-"`
	// LegacyDataDir is the former data_dir key, accepted but ignored.
	LegacyDataDir string `yaml:"data_dir"`
	Listen        string `yaml:"listen"`
	// HTTPS is true to serve HTTPS; left out, it is false: plain HTTP,
	// for instance behind a TLS proxy.
	HTTPS *bool `yaml:"https"`
	// The certificate for HTTPS, see Certificate.
	TLSCert       string `yaml:"tls_cert"`
	TLSCertPW     string `yaml:"tls_cert_pw"`
	TLSCertPWFile string `yaml:"tls_cert_pw_file"`
	TLSKey        string `yaml:"tls_key"`
	TLSKeyPW      string `yaml:"tls_key_pw"`
	TLSKeyPWFile  string `yaml:"tls_key_pw_file"`
	TLSCA         string `yaml:"tls_ca"`
	TLSCAPW       string `yaml:"tls_ca_pw"`
	TLSCAPWFile   string `yaml:"tls_ca_pw_file"`
	// The ML-DSA certificate for clients that can check one, see
	// PQCCertificate.
	TLSPQCCert       string `yaml:"tls_pqc_cert"`
	TLSPQCCertPW     string `yaml:"tls_pqc_cert_pw"`
	TLSPQCCertPWFile string `yaml:"tls_pqc_cert_pw_file"`
	TLSPQCKey        string `yaml:"tls_pqc_key"`
	TLSPQCKeyPW      string `yaml:"tls_pqc_key_pw"`
	TLSPQCKeyPWFile  string `yaml:"tls_pqc_key_pw_file"`
	TLSPQCCA         string `yaml:"tls_pqc_ca"`
	TLSPQCCAPW       string `yaml:"tls_pqc_ca_pw"`
	TLSPQCCAPWFile   string `yaml:"tls_pqc_ca_pw_file"`
	// TLSPQCWithoutCross serves the ML-DSA certificate also when clients
	// that trust only the CA of the other one cannot check it.
	TLSPQCWithoutCross bool `yaml:"tls_pqc_without_cross"`
	// What clients may use to connect over HTTPS; TLSPolicy is these three
	// parsed.
	TLSMinVersion   string    `yaml:"tls_min_version"`
	TLSCipherSuites []string  `yaml:"tls_cipher_suites"`
	TLSKeyExchange  []string  `yaml:"tls_key_exchange"`
	TLSPolicy       TLSPolicy `yaml:"-"`

	IdleTimeout time.Duration `yaml:"idle_timeout"`
	// MaxSession ends a login after so long, also while it is used.
	MaxSession time.Duration `yaml:"max_session"`
	// DeviceBoundSessions is false to not bind logins to their device; left
	// out, it is true.
	DeviceBoundSessions *bool `yaml:"device_bound_sessions"`
	MaxUploadMB         int64 `yaml:"max_upload_mb"`
	// PasswordHash is the server password of an installation from before
	// 0.26, when it became the password of the administrator "admin": it
	// moves to the account in the data folder at the next start.
	PasswordHash string   `yaml:"password_hash"`
	WebAuthn     WebAuthn `yaml:"webauthn"`
	// TrustedProxies are the addresses (IP or CIDR) of reverse proxies
	// whose X-Forwarded-For and X-Forwarded-Proto headers are believed.
	TrustedProxies []string `yaml:"trusted_proxies"`
	// Proxies is TrustedProxies parsed.
	Proxies []netip.Prefix `yaml:"-"`
}

// TLS reports whether the web UI is served over HTTPS.
func (g General) TLS() bool { return g.HTTPS != nil && *g.HTTPS }

// CertFiles are the files of a certificate for HTTPS, as absolute paths.
type CertFiles struct {
	Cert, Key, CA       string
	CertPW, KeyPW, CAPW Secret
	// Prefix begins the names of these settings, such as "tls_".
	Prefix string
}

// Empty reports whether nothing is configured.
func (f CertFiles) Empty() bool {
	return f.Cert == "" && f.Key == "" && f.CA == "" && f.CertPW == Secret{} && f.KeyPW == Secret{} && f.CAPW == Secret{}
}

// Certificate returns the files of the certificate for HTTPS.
func (g General) Certificate() CertFiles {
	return CertFiles{Prefix: "tls_", Cert: g.TLSCert, Key: g.TLSKey, CA: g.TLSCA,
		CertPW: Secret{g.TLSCertPW, g.TLSCertPWFile}, KeyPW: Secret{g.TLSKeyPW, g.TLSKeyPWFile}, CAPW: Secret{g.TLSCAPW, g.TLSCAPWFile}}
}

// PQCCertificate returns the files of the ML-DSA certificate for HTTPS.
func (g General) PQCCertificate() CertFiles {
	return CertFiles{Prefix: "tls_pqc_", Cert: g.TLSPQCCert, Key: g.TLSPQCKey, CA: g.TLSPQCCA,
		CertPW: Secret{g.TLSPQCCertPW, g.TLSPQCCertPWFile}, KeyPW: Secret{g.TLSPQCKeyPW, g.TLSPQCKeyPWFile},
		CAPW: Secret{g.TLSPQCCAPW, g.TLSPQCCAPWFile}}
}

// WebAuthn configures security keys and passkeys as unlock methods. They
// are bound to RPID, so they are offered only when it is set.
type WebAuthn struct {
	RPID    string   `yaml:"rp_id"`
	RPName  string   `yaml:"rp_name"`
	Origins []string `yaml:"origins"`
	// OpenDatabases is false when a server passkey opens no database at
	// the server login, only in the database's own login; left out, it is
	// true.
	OpenDatabases *bool `yaml:"open_databases"`
}

// NoDeviceBinding reports whether logins are not bound to their device.
func (g General) NoDeviceBinding() bool {
	return g.DeviceBoundSessions != nil && !*g.DeviceBoundSessions
}

// KeepLocked reports whether the server login leaves every database locked.
func (w WebAuthn) KeepLocked() bool { return w.OpenDatabases != nil && !*w.OpenDatabases }

// Enabled reports whether security keys and passkeys can be used.
func (w WebAuthn) Enabled() bool { return w.RPID != "" }

// DefaultRPName is the relying party name shown by authenticators.
const DefaultRPName = "OpenKCA"

// Database is one database section.
type Database struct {
	Name     string `yaml:"name"`
	Type     string `yaml:"type"`
	Path     string `yaml:"path"`
	Password string `yaml:"password"`
	// PasswordFile is a file that holds what Password otherwise would, such
	// as a mounted Kubernetes secret or a systemd credential.
	PasswordFile string `yaml:"password_file"`
}

// Background reports whether OpenKCA keeps the database open on its own.
func (d Database) Background() bool { return d.Password != "" || d.PasswordFile != "" }

// maxPasswordFile is the largest password file read, in bytes.
const maxPasswordFile = 4096

// Secret returns the database's password or background secret; empty when
// the database has none.
func (d Database) Secret() ([]byte, error) { return Secret{d.Password, d.PasswordFile}.Read() }

// Secret is a password, or a file that holds it.
type Secret struct{ Value, File string }

// Path returns the file, "" without one.
func (s Secret) Path() (string, error) {
	rest, ok := strings.CutPrefix(s.File, credentials)
	if !ok {
		return s.File, nil
	}
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	if dir == "" {
		return "", errors.New("systemd passes no credentials (CREDENTIALS_DIRECTORY is not set); add LoadCredential= to the service")
	}
	return filepath.Join(dir, rest), nil
}

// Read returns the password, read from the file if there is one (without
// the line break at its end).
func (s Secret) Read() ([]byte, error) {
	if s.File == "" {
		return []byte(s.Value), nil
	}
	path, err := s.Path()
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxPasswordFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxPasswordFile {
		return nil, fmt.Errorf("%s is too large for a password", path)
	}
	if b = bytes.TrimRight(b, "\r\n"); len(b) == 0 {
		return nil, fmt.Errorf("%s is empty", path)
	}
	return b, nil
}

// credentials at the start of a password file's path stands for the folder systemd
// passes a service's credentials in. It is known only inside the service,
// so Path resolves it, not Parse, which "openkca setup" uses as well.
const credentials = "${CREDENTIALS_DIRECTORY}/"

// Config is a parsed and checked configuration. Paths are absolute.
type Config struct {
	File    string // the configuration file
	General General
	// Warnings are problems that do not stop OpenKCA, to be logged.
	Warnings  []string
	CRL       CRL
	EST       EST
	ACME      ACME
	Audit     Audit
	Databases []Database
}

// PackagedPath is the configuration file of the package this binary was
// built for, read by its service; "" for a plain binary.
func PackagedPath() string {
	if packagedPath == "" {
		return ""
	}
	return filepath.Clean(os.ExpandEnv(packagedPath))
}

// DefaultPath is the package's configuration file in a package build,
// otherwise config.yaml in the folder of the running executable.
func DefaultPath() (string, error) {
	if p := PackagedPath(); p != "" {
		return p, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	return filepath.Join(filepath.Dir(exe), FileName), nil
}

// Load reads and checks a configuration file.
func Load(path string) (*Config, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("configuration file %s not found; run \"openkca setup\" in a terminal or see config.example.yaml", abs)
		}
		return nil, err
	}
	c, err := Parse(b, filepath.Dir(abs))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", abs, err)
	}
	c.File = abs
	return c, nil
}

// Parse parses a configuration; relative paths resolve against base.
func Parse(b []byte, base string) (*Config, error) {
	var raw struct {
		General   General    `yaml:"general"`
		CRL       CRL        `yaml:"crl"`
		EST       EST        `yaml:"est"`
		ACME      ACME       `yaml:"acme"`
		Audit     Audit      `yaml:"audit"`
		Databases []Database `yaml:"databases"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&raw); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	c := &Config{General: raw.General, CRL: raw.CRL, EST: raw.EST, ACME: raw.ACME, Audit: raw.Audit, Databases: raw.Databases}
	if err := c.check(base); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Config) check(base string) error {
	g := &c.General
	g.DataDir = filepath.Join(base, DataDirName)
	if strings.TrimSpace(g.LegacyDataDir) != "" {
		c.Warnings = append(c.Warnings, fmt.Sprintf("general.data_dir is no longer used and ignored: the data folder is always %s; remove the line", g.DataDir))
	}
	if g.Listen == "" {
		g.Listen = DefaultListen
	}
	// Whether they are good is for the server, and the setup wizard, to say.
	for _, p := range []*string{&g.TLSCert, &g.TLSKey, &g.TLSCA, &g.TLSCertPWFile, &g.TLSKeyPWFile, &g.TLSCAPWFile,
		&g.TLSPQCCert, &g.TLSPQCKey, &g.TLSPQCCA, &g.TLSPQCCertPWFile, &g.TLSPQCKeyPWFile, &g.TLSPQCCAPWFile} {
		if *p = strings.TrimSpace(*p); *p != "" && !strings.HasPrefix(*p, credentials) {
			*p = resolve(base, *p)
		}
	}
	var err error
	if g.TLSPolicy, err = g.policy(); err != nil {
		return err
	}
	switch {
	case g.IdleTimeout == 0:
		g.IdleTimeout = DefaultIdleTimeout
	case g.IdleTimeout < time.Minute:
		return errors.New("general.idle_timeout must be at least 1m")
	}
	switch {
	case g.MaxSession == 0:
		g.MaxSession = DefaultMaxSession
	case g.MaxSession < 5*time.Minute:
		return errors.New("general.max_session must be at least 5m")
	}
	switch {
	case g.MaxUploadMB == 0:
		g.MaxUploadMB = DefaultMaxUploadMB
	case g.MaxUploadMB < 0 || g.MaxUploadMB > 1<<20:
		return errors.New("general.max_upload_mb must be between 1 and 1048576")
	}
	g.PasswordHash = strings.TrimSpace(g.PasswordHash)
	g.Proxies = nil
	for i, raw := range g.TrustedProxies {
		p, err := parsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return fmt.Errorf("general.trusted_proxies[%d]: %q is not an IP address or CIDR range", i, raw)
		}
		g.Proxies = append(g.Proxies, p)
	}
	listen := g.Listen
	if !g.TLS() {
		listen = "" // the proxy's port is not known
	}
	if err := g.WebAuthn.check(listen); err != nil {
		return err
	}
	if err := c.CRL.check(); err != nil {
		return err
	}
	if err := c.EST.check(); err != nil {
		return err
	}
	if err := c.ACME.check(); err != nil {
		return err
	}
	if err := c.Audit.check(base); err != nil {
		return err
	}

	names, files := map[string]int{}, map[string]int{}
	for i := range c.Databases {
		d := &c.Databases[i]
		where := fmt.Sprintf("databases[%d]", i)
		d.Name = strings.TrimSpace(d.Name)
		if d.Name == "" {
			return fmt.Errorf("%s: name is required", where)
		}
		where = fmt.Sprintf("%s (%s)", where, d.Name)
		if j, dup := names[d.Name]; dup {
			return fmt.Errorf("%s: name already used by databases[%d]", where, j)
		}
		names[d.Name] = i
		if d.Type == "" {
			d.Type = TypeFile
		}
		if d.Type != TypeFile {
			return fmt.Errorf("%s: unknown type %q (only %q)", where, d.Type, TypeFile)
		}
		p, err := dataPath(g.DataDir, d.Path)
		if err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		d.Path = p
		if d.PasswordFile = strings.TrimSpace(d.PasswordFile); d.PasswordFile != "" {
			if d.Password != "" {
				return fmt.Errorf("%s: password and password_file exclude each other", where)
			}
			if !strings.HasPrefix(d.PasswordFile, credentials) {
				d.PasswordFile = resolve(base, d.PasswordFile)
			}
		}
		// The file name without .okca is the database's name in URLs and
		// folders, so it must be unique too.
		stem := strings.ToLower(strings.TrimSuffix(filepath.Base(p), filepath.Ext(p)))
		if j, dup := files[stem]; dup {
			return fmt.Errorf("%s: file name %s already used by databases[%d]", where, filepath.Base(p), j)
		}
		files[stem] = i
	}
	return nil
}

// check validates the base URLs: plain http:// with a host, no query or
// fragment, each once.
func (c *CRL) check() error {
	seen := map[string]bool{}
	for i, raw := range c.BaseURLs {
		where := fmt.Sprintf("crl.base_urls[%d]", i)
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		switch {
		case u.Scheme != "http":
			return fmt.Errorf("%s: %q must be an http:// URL (CRLs and CA certificates are published over plain HTTP)", where, raw)
		case u.Host == "" || u.Hostname() == "":
			return fmt.Errorf("%s: %q has no host", where, raw)
		case u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
			return fmt.Errorf("%s: %q must not have a user, query or fragment", where, raw)
		}
		norm := strings.TrimRight(u.String(), "/")
		if seen[norm] {
			return fmt.Errorf("%s: %q is listed twice", where, raw)
		}
		seen[norm] = true
		c.BaseURLs[i] = norm
	}
	return nil
}

var hostLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// parsePrefix parses a CIDR range or a single IP address.
func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return p.Masked(), err
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()), nil
}

// CheckRPID checks rp_id, the host name for security keys and passkeys,
// as general.webauthn.rp_id; "" (off) is valid.
func CheckRPID(rpID string) error {
	w := WebAuthn{RPID: rpID}
	return w.check("")
}

// check validates the WebAuthn section: rp_id a domain name (WebAuthn does
// not work with IP addresses), each origin an https:// URL on rp_id or a
// subdomain of it. Without origins, https://<rp_id> and, for another port
// than 443, https://<rp_id>:<port of listen> are allowed; listen is "" when
// a TLS proxy serves the web UI.
func (w *WebAuthn) check(listen string) error {
	w.RPID = strings.ToLower(strings.TrimSpace(w.RPID))
	w.RPName = strings.TrimSpace(w.RPName)
	if w.RPID == "" {
		if len(w.Origins) > 0 || w.RPName != "" || w.OpenDatabases != nil {
			return errors.New("general.webauthn: rp_id is required")
		}
		return nil
	}
	if net.ParseIP(strings.Trim(w.RPID, "[]")) != nil {
		return fmt.Errorf("general.webauthn.rp_id: %q is an IP address; security keys and passkeys need a domain name", w.RPID)
	}
	labels := strings.Split(w.RPID, ".")
	for _, l := range labels {
		if !hostLabel.MatchString(l) {
			return fmt.Errorf("general.webauthn.rp_id: %q is not a domain name (no scheme, port or path)", w.RPID)
		}
	}
	if w.RPName == "" {
		w.RPName = DefaultRPName
	}
	if len(w.Origins) == 0 {
		w.Origins = []string{"https://" + w.RPID}
		if _, port, err := net.SplitHostPort(listen); err == nil && port != "" && port != "443" {
			w.Origins = append(w.Origins, "https://"+net.JoinHostPort(w.RPID, port))
		}
		return nil
	}
	for i, raw := range w.Origins {
		where := fmt.Sprintf("general.webauthn.origins[%d]", i)
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		host := strings.ToLower(u.Hostname())
		switch {
		case u.Scheme != "https":
			return fmt.Errorf("%s: %q must be an https:// URL", where, raw)
		case host != w.RPID && !strings.HasSuffix(host, "."+w.RPID):
			return fmt.Errorf("%s: %q is not on %s or a subdomain of it", where, raw, w.RPID)
		case u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "":
			return fmt.Errorf("%s: %q must be scheme, host and port only", where, raw)
		}
		w.Origins[i] = "https://" + strings.ToLower(u.Host)
	}
	return nil
}

// dataPath checks a database path from the configuration: relative to the
// data folder, inside it, and a .okca file.
func dataPath(dataDir, p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", errors.New("path is required")
	}
	if filepath.IsAbs(p) {
		return "", errors.New("path must be relative to the data folder")
	}
	clean := filepath.Clean(filepath.FromSlash(p))
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", errors.New("path must stay inside the data folder")
	}
	for _, part := range strings.Split(clean, string(filepath.Separator)) {
		if strings.HasPrefix(part, ".") {
			return "", errors.New("path must not contain hidden files or folders")
		}
	}
	switch strings.ToLower(filepath.Ext(clean)) {
	case ".okca":
		if filepath.Ext(clean) != ".okca" {
			return "", errors.New("the file extension must be .okca in lower case")
		}
	case ".xdb":
		return "", errors.New("an XCA database (.xdb) cannot be configured: open it once in the web UI to convert it, then configure the .okca file")
	default:
		return "", errors.New("path must name an OpenKCA database (.okca)")
	}
	return filepath.Join(dataDir, clean), nil
}

func resolve(base, p string) string {
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	return filepath.Join(base, p)
}

// HasPasswords reports whether the file holds any password.
func (c *Config) HasPasswords() bool {
	g := &c.General
	if g.TLSCertPW != "" || g.TLSKeyPW != "" || g.TLSCAPW != "" || g.TLSPQCCertPW != "" || g.TLSPQCKeyPW != "" || g.TLSPQCCAPW != "" {
		return true
	}
	for _, d := range c.Databases {
		if d.Password != "" {
			return true
		}
	}
	return false
}

// CheckPermissions returns a warning when the file holds passwords and others than its owner may read it. Windows has ACLs, not
// mode bits: the MSI restricts the folder instead.
func (c *Config) CheckPermissions() string {
	if !c.HasPasswords() || runtime.GOOS == "windows" {
		return ""
	}
	fi, err := os.Stat(c.File)
	if err != nil {
		return ""
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Sprintf("%s holds passwords and is readable by others (mode %04o); use chmod 600", c.File, fi.Mode().Perm())
	}
	return ""
}
