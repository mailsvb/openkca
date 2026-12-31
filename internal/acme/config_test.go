package acme

import (
	"encoding/json"
	"fmt"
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
		{"version", func(c *Config) { c.Version = 4 }, "version 4"},
		{"terms", func(c *Config) { c.Terms = "javascript:alert(1)" }, "not a web address"},
		{"no challenge", func(c *Config) { c.Challenges = nil }, "no challenge type"},
		{"unknown challenge", func(c *Config) { c.Challenges = []string{"tls-sni-01"} }, "unknown challenge"},
		{"no DNS", func(c *Config) { c.DNS, c.SystemDNS = nil, false }, "no DNS server"},
		{"system in the list", func(c *Config) { c.DNS = []string{"System"} }, "switch on the system's DNS server"},
		{"recheck", func(c *Config) { c.RecheckSeconds = 5 }, "between 10 and 3600"},
		{"proofs", func(c *Config) { c.ProofHours = 0 }, "pre-authorizations"},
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
	c := Default()
	if c.InternalNamesPublicDNS() {
		t.Error("the machine's own resolver is not public")
	}
	if k := NewChecker(c); len(k.Servers) != 4 || k.Servers[0].IsValid() || k.Servers[1].String() != "8.8.8.8:53" {
		t.Errorf("servers %v, want the system's first", k.Servers)
	}
	c.DNS = nil
	if r := c.Validate(); len(r) > 0 {
		t.Errorf("only the system's DNS server: %v", r)
	}
	c = Default()
	c.SystemDNS = false
	if !c.InternalNamesPublicDNS() {
		t.Error("internal names are allowed with public servers only")
	}
	if k := NewChecker(c); len(k.Servers) != 3 || !k.Servers[0].IsValid() {
		t.Errorf("servers %v, want only the list", k.Servers)
	}
	c.DNS = append(c.DNS, "10.0.0.1")
	if c.InternalNamesPublicDNS() {
		t.Error("10.0.0.1 is not public")
	}
	c = Default()
	c.SystemDNS = false
	c.SAN.DNS.Patterns = []string{"*.example.com"}
	if c.InternalNamesPublicDNS() {
		t.Error("example.com is not an internal domain")
	}
}

// TestUpgrade reads a config as version 1 and version 2 stored it.
func TestUpgrade(t *testing.T) {
	c := Default()
	b, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	delete(m, "backdate")
	m["version"], m["proof_hours"], m["system_dns"] = 2, 5, false
	b, _ = json.Marshal(m)
	v2 := c
	v2.ProofHours, v2.SystemDNS = 5, false
	if got, err := Parse(b); err != nil || !reflect.DeepEqual(got, v2) || got.Backdate != issuance.DefaultBackdate {
		t.Errorf("version 2: %v\n got %+v\nwant %+v", err, got, v2)
	}
	for _, k := range []string{"terms_required", "system_dns", "recheck_seconds", "proof_hours"} {
		if _, ok := m[k]; !ok {
			t.Errorf("%s is not stored", k)
		}
		delete(m, k)
	}
	m["version"], m["retry_seconds"], m["terms"] = 1, 60, "https://ca.example.org/terms"
	m["dns"], m["order_hours"] = []string{"10.0.0.1", "system"}, 48
	b, _ = json.Marshal(m)
	c.Terms, c.DNS, c.OrderHours = "https://ca.example.org/terms", []string{"10.0.0.1"}, 48
	got, err := Parse(b)
	if err != nil || !reflect.DeepEqual(got, c) {
		t.Errorf("%v\n got %+v\nwant %+v", err, got, c)
	}
	if r := got.Validate(); len(r) > 0 {
		t.Error(r)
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

func TestNamesInDNS(t *testing.T) {
	many := make([]string, MaxNames+1)
	for i := range many {
		many[i] = fmt.Sprintf("ca%d.example", i)
	}
	for name, tt := range map[string]struct {
		names []string
		caa   bool
		types []string
		want  string
	}{
		"nothing":         {},
		"only names":      {names: []string{"ca.example", "xn--c-1fa.example", "localca"}},
		"CAA":             {names: []string{"ca.example"}, caa: true},
		"CAA without":     {caa: true, want: "need a name"},
		"persist":         {names: []string{"ca.example"}, types: []string{DNSPersist01}},
		"persist without": {types: []string{DNSPersist01}, want: "need a name"},
		"upper case":      {names: []string{"CA.example"}, want: "is not a host name"},
		"a dot":           {names: []string{"ca.example."}, want: "is not a host name"},
		"an address":      {names: []string{"https://ca.example"}, want: "is not a host name"},
		"too many":        {names: many, want: "more than 10"},
	} {
		c := Default()
		c.Names, c.CAA, c.Challenges = tt.names, tt.caa, append(c.Challenges, tt.types...)
		if got := strings.Join(c.Validate(), "; "); (got == "") != (tt.want == "") || !strings.Contains(got, tt.want) {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}
	c := Default()
	c.Challenges = append(c.Challenges, DNSPersist01)
	if !slices.Contains(c.Offered("ip", false), DNSPersist01) || !slices.Equal(c.Offered("dns", true), []string{DNS01, DNSPersist01}) {
		t.Errorf("offered: %v %v", c.Offered("ip", false), c.Offered("dns", true))
	}
	if slices.Contains(Default().Challenges, DNSPersist01) || Default().CAA {
		t.Error("a new connector has what is a draft")
	}
}
