package acme

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/mailsvb/openkca/internal/issuance"
)

func TestConfig(t *testing.T) {
	d := Default()
	if r := d.Validate(); len(r) > 0 {
		t.Fatalf("default: %v", r)
	}
	b, err := d.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Parse(b); err != nil || !reflect.DeepEqual(got, d) {
		t.Errorf("round trip: %v\n got %+v\nwant %+v", err, got, d)
	}
	for _, tt := range []struct {
		name string
		mod  func(c *Config)
		want string
	}{
		{"version", func(c *Config) { c.Version = 2 }, "version 2"},
		{"terms", func(c *Config) { c.Terms = "javascript:alert(1)" }, "not a web address"},
		{"no challenge", func(c *Config) { c.Challenges = nil }, "no challenge type"},
		{"unknown challenge", func(c *Config) { c.Challenges = []string{"tls-sni-01"} }, "unknown challenge"},
		{"no DNS", func(c *Config) { c.DNS = nil }, "no DNS server"},
		{"DNS name", func(c *Config) { c.DNS = []string{"dns.google"} }, "not the IP address"},
		{"network", func(c *Config) { c.Networks = []string{"10.0.0.0"} }, "bad network"},
		{"lifetime", func(c *Config) { c.OrderHours = 0 }, "order lifetime"},
		{"cleanup", func(c *Config) { c.CleanCerts = -1 }, "expired certificates"},
		{"e-mail", func(c *Config) { c.SAN.Email = issuance.EmailRule{Enabled: true, Domains: []string{"*"}} }, "cannot verify"},
		{"no names", func(c *Config) { c.SAN.DNS.Enabled, c.SAN.IP.Enabled = false, false }, "neither DNS"},
		{"fixed CN", func(c *Config) { c.Subject.Rules[0].Mode, c.Subject.Rules[0].Value = issuance.ModeFixed, "x" }, "the CN can only"},
		{"O from the CSR", func(c *Config) {
			c.Subject.Rules = append(c.Subject.Rules, issuance.DNRule{Attr: "O", Mode: issuance.ModeOptional})
		}, "O must have a fixed value"},
		{"rules", func(c *Config) { c.Keys = issuance.KeyRules{} }, "no key type"},
	} {
		c := Default()
		tt.mod(&c)
		if r := strings.Join(c.Validate(), "\n"); !strings.Contains(r, tt.want) {
			t.Errorf("%s: want %q in %q", tt.name, tt.want, r)
		}
	}
}

func TestDNSServers(t *testing.T) {
	for in, want := range map[string]string{"8.8.8.8": "8.8.8.8:53", " 10.0.0.1:5353": "10.0.0.1:5353", "2001:db8::1": "[2001:db8::1]:53",
		"[2001:db8::1]:54": "[2001:db8::1]:54", "[2001:db8::1]": "[2001:db8::1]:53"} {
		if a, err := ParseDNSServer(in); err != nil || a.String() != want {
			t.Errorf("%q = %v, %v; want %s", in, a, err, want)
		}
	}
	if a, err := ParseDNSServer("System"); err != nil || a.IsValid() {
		t.Errorf("system = %v, %v", a, err)
	}
	c := Default()
	if !c.InternalNamesPublicDNS() {
		t.Error("the default allows internal names with public servers only")
	}
	c.DNS = append(c.DNS, SystemDNS)
	if c.InternalNamesPublicDNS() {
		t.Error("the machine's own resolver is not public")
	}
	c = Default()
	c.SAN.DNS.Patterns = []string{"*.example.com"}
	if c.InternalNamesPublicDNS() {
		t.Error("example.com is not an internal domain")
	}
}

func TestOffered(t *testing.T) {
	c := Default()
	if got := c.Offered("dns", false); len(got) != 3 {
		t.Errorf("host name: %v", got)
	}
	if got := c.Offered("dns", true); !slices.Equal(got, []string{DNS01}) {
		t.Errorf("wildcard: %v", got)
	}
	if got := c.Offered("ip", false); !slices.Equal(got, []string{HTTP01, TLSALPN01}) {
		t.Errorf("IP address: %v", got)
	}
}
