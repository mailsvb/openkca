// Package acme holds what an ACME (RFC 8555) connector consists of besides
// its HTTP interface: the configuration, the signed requests (JWS) and
// their keys, and the checks of the challenges. Package acmeserver serves
// it.
//
// The package may import store; store must never import acme.
package acme

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/mailsvb/openkca/internal/issuance"
	"github.com/mailsvb/openkca/internal/tmpl"
)

// Version is the config format this package writes. Version 1 had no
// switches for the terms of service and the system's DNS server, which was
// an entry of the DNS list, and repeated failing checks only once. Version
// 2 had no backdating.
const Version = 3

// Challenge types.
const (
	HTTP01    = "http-01"     // RFC 8555, 8.3
	DNS01     = "dns-01"      // RFC 8555, 8.4
	TLSALPN01 = "tls-alpn-01" // RFC 8737

	DNSPersist01 = "dns-persist-01" // draft-ietf-acme-dns-persist-04
)

// ChallengeTypes lists the supported challenge types.
var ChallengeTypes = []string{HTTP01, DNS01, TLSALPN01, DNSPersist01}

// Limits of the settings.
const (
	MaxOrderHours   = 30 * 24
	MaxRetrySeconds = 3600
	MinRecheck      = 10
	MaxRecheck      = 3600
	MaxProofHours   = 30 * 24
	MaxCleanDays    = 3650
	MaxNames        = 10
)

// Config is an ACME connector's configuration, stored as versioned JSON in
// connectors.config.
type Config struct {
	Version int `json:"version"`
	// EAB requires an external account binding of every account.
	EAB bool `json:"eab"`
	// Terms is the URL of the terms of service, "" for the ones OpenKCA
	// serves. TermsRequired refuses clients that do not agree to them.
	Terms         string `json:"terms,omitempty"`
	TermsRequired bool   `json:"terms_required"`
	// Challenges are the challenge types offered.
	Challenges []string `json:"challenges"`
	// SystemDNS asks the resolver of the machine OpenKCA runs on, before the
	// servers of DNS.
	SystemDNS bool `json:"system_dns"`
	// DNS are the servers asked, in this order: IP addresses, with a port if
	// it is not 53.
	DNS []string `json:"dns"`
	// Names are this CA's names in DNS, lower-case host names: in the CAA
	// records that allow it to issue, and in the records of dns-persist-01.
	// The first is the one to use for new records.
	Names []string `json:"ca_names,omitempty"`
	// CAA refuses names whose CAA records do not allow this CA to issue.
	CAA bool `json:"caa,omitempty"`
	// Networks (CIDRs) limits the addresses the checks connect to. Empty
	// means every address except loopback, link-local and multicast ones.
	Networks []string `json:"networks"`
	// OrderHours is how long a client has to complete an order.
	OrderHours int `json:"order_hours"`
	// RetrySeconds is how long a failing check is repeated in one round;
	// RecheckSeconds after it the next round begins, for as long as the
	// authorization is open.
	RetrySeconds   int `json:"retry_seconds"`
	RecheckSeconds int `json:"recheck_seconds"`
	// ProofHours is how long new orders can use a name proven in advance.
	ProofHours int `json:"proof_hours"`
	// MaxOrders limits the open orders of an account, 0 = no limit.
	MaxOrders int `json:"max_orders"`
	// CleanOrders deletes finished orders after this many days, CleanCerts
	// moves expired certificates to the trash after this many days; 0 =
	// never.
	CleanOrders int `json:"clean_orders"`
	CleanCerts  int `json:"clean_certs"`
	// Rules decide the keys, names and contents of the certificates.
	// SAN.Max limits the names of an order. The lifetime in Profile.Validity
	// is not used: the connector's profiles (db.ACMEProfile) have theirs,
	// see For.
	issuance.Rules
}

// Default is a new connector's configuration: the default rules for names
// and keys, a TLS server profile, every challenge type but the one that is
// a draft, the system's DNS server and, after it, public ones.
func Default() Config {
	r := issuance.Default()
	r.SAN.Max = 100
	r.SAN.CopyCN = false
	r.Profile.Ext.EKU = []string{"serverAuth"}
	r.Profile.Validity = tmpl.Validity{N: 90, Unit: 0}
	return Config{
		Version:        Version,
		TermsRequired:  true,
		Challenges:     []string{HTTP01, DNS01, TLSALPN01},
		SystemDNS:      true,
		DNS:            []string{"8.8.8.8", "9.9.9.9", "1.1.1.1"},
		OrderHours:     24,
		RetrySeconds:   15,
		RecheckSeconds: 90,
		ProofHours:     24,
		MaxOrders:      100,
		CleanOrders:    90,
		CleanCerts:     30,
		Rules:          r,
	}
}

// For returns the rules for certificates with a profile's lifetime.
func (c Config) For(lifetime tmpl.Validity) issuance.Rules {
	r := c.Rules
	r.Profile.Validity = tmpl.Validity{N: lifetime.N, Unit: lifetime.Unit}
	return r
}

// upgrade makes a version 1 or 2 config a current one. What the version did
// not have, and for version 1 the time to repeat a check, get the defaults.
func (c *Config) upgrade() {
	d := Default()
	if c.Version == 1 {
		c.TermsRequired, c.SystemDNS = d.TermsRequired, d.SystemDNS
		c.RetrySeconds, c.RecheckSeconds, c.ProofHours = d.RetrySeconds, d.RecheckSeconds, d.ProofHours
		c.DNS = slices.DeleteFunc(c.DNS, isSystemDNS)
	}
	c.Version, c.Backdate = Version, d.Backdate
}

// Parse reads a stored config; one of an older version is upgraded.
func Parse(b []byte) (Config, error) {
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return Config{}, fmt.Errorf("acme: config: %w", err)
	}
	if c.Version == 1 || c.Version == 2 {
		c.upgrade()
	}
	if c.Version != Version {
		return Config{}, fmt.Errorf("acme: config version %d is not supported", c.Version)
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
	add := func(format string, a ...any) { r = append(r, fmt.Sprintf(format, a...)) }
	if c.Version != Version {
		add("config version %d is not supported", c.Version)
	}
	if c.Terms != "" {
		if u, err := url.Parse(c.Terms); err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" {
			add("the terms of service %q are not a web address", c.Terms)
		}
	}
	if len(c.Challenges) == 0 {
		add("no challenge type is enabled")
	}
	for _, t := range c.Challenges {
		if !slices.Contains(ChallengeTypes, t) {
			add("unknown challenge type %q", t)
		}
	}
	if len(c.Names) == 0 && (c.CAA || slices.Contains(c.Challenges, DNSPersist01)) {
		add("CAA records and dns-persist-01 need a name of this CA in DNS")
	}
	if len(c.Names) > MaxNames {
		add("more than %d names of this CA in DNS", MaxNames)
	}
	for _, n := range c.Names {
		if !validName(n) {
			add("%q is not a host name in lower case", n)
		}
	}
	if len(c.DNS) == 0 && !c.SystemDNS {
		add("no DNS server is set")
	}
	for _, s := range c.DNS {
		if isSystemDNS(s) {
			add("%q is not needed in the list of DNS servers: switch on the system's DNS server instead", s)
		} else if _, err := ParseDNSServer(s); err != nil {
			add("%v", err)
		}
	}
	for _, n := range c.Networks {
		if _, err := netip.ParsePrefix(strings.TrimSpace(n)); err != nil {
			add("bad network %q", n)
		}
	}
	for _, l := range []struct {
		what            string
		got, least, max int
	}{
		{"the order lifetime in hours", c.OrderHours, 1, MaxOrderHours},
		{"the time to retry a failing authorization in seconds", c.RetrySeconds, 0, MaxRetrySeconds},
		{"the time until open authorizations are checked again in seconds", c.RecheckSeconds, MinRecheck, MaxRecheck},
		{"the hours pre-authorizations are valid for", c.ProofHours, 1, MaxProofHours},
		{"the number of open orders", c.MaxOrders, 0, 1_000_000},
		{"the days until orders are deleted", c.CleanOrders, 0, MaxCleanDays},
		{"the days until expired certificates go to the trash", c.CleanCerts, 0, MaxCleanDays},
	} {
		if l.got < l.least || l.got > l.max {
			add("%s must be between %d and %d", l.what, l.least, l.max)
		}
	}
	// A client proves DNS names and IP addresses, and nothing else about
	// itself: no other name or subject attribute may come from the CSR.
	if c.SAN.Email.Enabled || c.SAN.URI.Enabled {
		add("ACME cannot verify e-mail addresses and URIs")
	}
	if !c.SAN.DNS.Enabled && !c.SAN.IP.Enabled {
		add("neither DNS names nor IP addresses are allowed")
	}
	for _, d := range c.Subject.Rules {
		switch cn := strings.EqualFold(d.Attr, "CN") || strings.EqualFold(d.Attr, "commonName"); {
		case cn && d.Mode != issuance.ModeOptional:
			add("the CN can only be one of the names of the order")
		case !cn && d.Mode != issuance.ModeFixed:
			add("subject attribute %s must have a fixed value", d.Attr)
		}
	}
	return append(r, c.Rules.Validate()...)
}

// isSystemDNS recognizes the entry that stood for the system's DNS server
// in version 1.
func isSystemDNS(s string) bool { return strings.EqualFold(strings.TrimSpace(s), "system") }

// ParseDNSServer reads an entry of Config.DNS: the address with its port.
func ParseDNSServer(s string) (netip.AddrPort, error) {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return netip.AddrPortFrom(a, 53), nil
	}
	if a, err := netip.ParseAddrPort(s); err == nil && a.Port() != 0 {
		return a, nil
	}
	return netip.AddrPort{}, fmt.Errorf("%q is not the IP address of a DNS server", s)
}

// internalSuffixes are domains that public DNS servers do not know.
var internalSuffixes = []string{".internal", ".local", ".lan", ".home", ".corp", ".intranet", ".private", ".home.arpa", ".test"}

// InternalNamesPublicDNS reports whether internal host names are allowed
// while every DNS server asked is a public one: they could not be resolved,
// and the public servers would learn them.
func (c Config) InternalNamesPublicDNS() bool {
	if c.SystemDNS || len(c.DNS) == 0 {
		return false
	}
	for _, s := range c.DNS {
		a, err := ParseDNSServer(s)
		if err != nil || a.Addr().IsPrivate() || !a.Addr().IsGlobalUnicast() {
			return false
		}
	}
	return c.SAN.DNS.Enabled && slices.ContainsFunc(c.SAN.DNS.Patterns, func(p string) bool {
		p = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(p), "."))
		return slices.ContainsFunc(internalSuffixes, func(s string) bool { return strings.HasSuffix(p, s) }) ||
			!strings.Contains(p, ".") && p != "*"
	})
}

// Offered lists the configured challenge types that can prove a name: IP
// addresses not by dns-01 (RFC 8738), wildcards only by DNS.
func (c Config) Offered(typ string, wildcard bool) []string {
	var out []string
	for _, t := range ChallengeTypes {
		if slices.Contains(c.Challenges, t) && (!wildcard || t == DNS01 || t == DNSPersist01) && (typ != "ip" || t != DNS01) {
			out = append(out, t)
		}
	}
	return out
}

// hostPort joins an address and a port.
func hostPort(a netip.Addr, port string) string { return net.JoinHostPort(a.String(), port) }
