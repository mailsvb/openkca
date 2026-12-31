package acme

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/db"
)

// TestAccountDigest uses the test vectors of the draft (13.2).
func TestAccountDigest(t *testing.T) {
	const thumb, account = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs", "https://ca.example/acct/123"
	for domain, want := range map[string]string{
		"example.com":        "5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw",
		"*":                  "NpDnSwUthQK8zCgFdefYxAdAVPnygMLbs9US6oO-5ug",
		"xn--fa-hia.example": "dc3zyKBvsc9_vyWQoZSyM4fgcN0d7jnr61730r7ekAw",
	} {
		if got := accountDigest(domain, thumb, account); got != "sha-256/"+want {
			t.Errorf("%s: %s, want %s", domain, got, want)
		}
	}
}

func TestCheckPersist(t *testing.T) {
	const thumb, account, issuer = "thumb", "https://ca.example/acme/web/acct/1", "ca.example"
	now := time.Now()
	digest := func(domain string) string { return "; accountdigest=" + accountDigest(domain, thumb, account) }
	at := func(d time.Duration) string { return fmt.Sprintf("; persistUntil=%d", now.Add(d).Unix()) }
	base := Persist{Name: dnsName("a.example"), AccountURL: account, Thumbprint: thumb, Issuers: []string{issuer, "old.example"}}
	wild := base
	wild.Wildcard = true
	sub := base
	sub.Name, sub.Ancestor = dnsName("x.y.a.example"), "a.example"
	ip4, ip6 := base, base
	ip4.Name, ip6.Name = db.ACMEName{Type: "ip", Value: "192.0.2.1"}, db.ACMEName{Type: "ip", Value: "2001:db8::1"}
	ok := issuer + digest("a.example")
	for name, tt := range map[string]struct {
		p       Persist
		at      string
		records []string
		want    string
		until   bool
	}{
		"exact":                  {base, "", []string{ok}, "", false},
		"any domain":             {base, "", []string{issuer + digest("*")}, "", false},
		"another name of the CA": {base, "", []string{"old.example" + digest("a.example")}, "", false},
		"among others":           {base, "", []string{"v=spf1 -all", "letsencrypt.org; accountdigest=x", issuer + "; accountdigest=sha-256/x", ok}, "", false},
		"no space":               {base, "", []string{issuer + ";accountdigest=" + accountDigest("a.example", thumb, account)}, "", false},
		"unknown parameter":      {base, "", []string{ok + "; foo=bar; policy=nonsense"}, "", false},
		"case of the names":      {base, "", []string{issuer + "; AccountDigest=" + accountDigest("a.example", thumb, account) + at(time.Hour)}, "", true},
		"until now":              {base, "", []string{ok + at(0)}, "", true},
		"ended":                  {base, "", []string{ok + at(-2*time.Second)}, "has ended", false},
		"wildcard":               {wild, "", []string{ok + "; policy=wildcard"}, "", false},
		"WILDCARD":               {wild, "", []string{ok + "; Policy=WildCard"}, "", false},
		"wildcard without":       {wild, "", []string{ok}, "is for this CA and account", false},
		"below":                  {sub, "", []string{ok + "; policy=wildcard"}, "", false},
		"below without":          {sub, "", []string{ok}, "is for this CA and account", false},
		"below, own digest":      {sub, "", []string{issuer + digest("x.y.a.example") + "; policy=wildcard"}, "is for this CA", false},
		"IPv4":                   {ip4, "_ip-validation-persist.1.2.0.192.in-addr.arpa", []string{issuer + digest("1.2.0.192.in-addr.arpa")}, "", false},
		"IPv4, policy":           {ip4, "_ip-validation-persist.1.2.0.192.in-addr.arpa", []string{issuer + digest("*") + "; policy=wildcard"}, "", false},
		"IPv6":                   {ip6, "_ip-validation-persist." + reverse6, []string{issuer + digest(reverse6)}, "", false},
		"nothing":                {base, "", nil, "there is no TXT record", false},
		"others":                 {base, "", []string{"hello"}, "is for this CA", false},
		"case of the CA":         {base, "", []string{strings.ToUpper(issuer) + digest("a.example")}, "is for this CA", false},
		"another domain":         {base, "", []string{issuer + digest("b.example")}, "is for this CA", false},
		"no digest":              {base, "", []string{issuer}, "is for this CA", false},
		"digest twice":           {base, "", []string{ok + digest("a.example")}, "is for this CA", false},
		"until twice":            {base, "", []string{ok + at(time.Hour) + at(time.Hour)}, "is for this CA", false},
		"bad until":              {base, "", []string{ok + "; persistUntil=+99999999999"}, "is for this CA", false},
		"draft 01":               {base, "", []string{issuer + "; accounturi=" + account}, "is for this CA", false},
		"both drafts":            {base, "", []string{ok + "; accounturi=" + account}, "is for this CA", false},
		"another hash":           {base, "", []string{issuer + "; accountdigest=sha-512/x"}, "is for this CA", false},
		"malformed":              {base, "", []string{ok + "; policy"}, "is for this CA", false},
	} {
		k, d, _ := fixture(t)
		where := tt.at
		if where == "" {
			where = "_validation-persist.a.example"
		}
		for _, r := range tt.records {
			d.TXT(where, r)
		}
		steps, until, err := k.CheckPersist(t.Context(), tt.p, now)
		if (err == nil) != (tt.want == "") || err != nil && !strings.Contains(err.Error(), tt.want) || len(steps) == 0 {
			t.Errorf("%s: %v %q", name, err, steps)
		}
		if until.IsZero() == tt.until {
			t.Errorf("%s: until %v", name, until)
		}
		if tt.want != "" || tt.p.Issuers[0] != issuer {
			continue
		}
		// What Record makes is what the check takes.
		k, d, _ = fixture(t)
		at, value, err := tt.p.Record(now.Add(time.Hour))
		if err != nil || at != where {
			t.Fatalf("%s: record at %q %v", name, at, err)
		}
		d.TXT(at, value)
		if _, until, err := k.CheckPersist(t.Context(), tt.p, now); err != nil || until.Unix() != now.Add(time.Hour).Unix() {
			t.Errorf("%s: own record %q: %v %v", name, value, until, err)
		}
	}
	other := base
	other.Thumbprint = "another"
	k, d, _ := fixture(t)
	d.TXT("_validation-persist.a.example", ok)
	if _, _, err := k.CheckPersist(t.Context(), other, now); err == nil {
		t.Error("another account used the record")
	}
	other = base
	other.AccountURL += "2"
	if _, _, err := k.CheckPersist(t.Context(), other, now); err == nil {
		t.Error("another address used the record")
	}
}

const reverse6 = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"

func TestCheckAncestor(t *testing.T) {
	for _, tt := range []struct{ typ, name, ancestor, want string }{
		{"dns", "x.y.example.org", "y.example.org", ""}, {"dns", "x.y.example.org", "example.org", ""}, {"dns", "nas.lan", "lan", ""},
		{"dns", "nas.home.arpa", "home.arpa", ""},
		{"dns", "x.example.org", "org", "unauthorized"}, {"dns", "x.example.co.uk", "co.uk", "unauthorized"}, {"dns", "x.github.io", "github.io", "unauthorized"},
		{"dns", "example.org", "example.org", "malformed"}, {"dns", "xexample.org", "example.org", "malformed"}, {"dns", "example.org", "x.example.org", "malformed"},
		{"dns", "x.example.org", "Example.org", "malformed"}, {"dns", "x.example.org", "example.org.", "malformed"}, {"ip", "10.0.0.1", "example.org", "malformed"},
	} {
		if got, _ := CheckAncestor(db.ACMEName{Type: tt.typ, Value: tt.name}, tt.ancestor); got != tt.want {
			t.Errorf("%s below %s: %q, want %q", tt.name, tt.ancestor, got, tt.want)
		}
	}
}

func TestPersistName(t *testing.T) {
	for in, want := range map[string]string{" NAS.Example.org. ": "dns nas.example.org false true", "*.example.org": "dns example.org true true",
		"192.0.2.1": "ip 192.0.2.1 false true", "[2001:DB8::1]": "ip 2001:db8::1 false true"} {
		n, wild, ok := PersistName(in)
		if got := fmt.Sprint(n.Type, " ", n.Value, " ", wild, " ", ok); got != want {
			t.Errorf("%q: %s", in, got)
		}
	}
	for _, in := range []string{"", "*", "a b", "*.*.example", "ä.example", "a..b", strings.Repeat("a.", 120) + "example"} {
		if _, _, ok := PersistName(in); ok {
			t.Errorf("%q is accepted", in)
		}
	}
	long := strings.Repeat("x", 300)
	if got := ZoneLine("a.example", long); got != `a.example. IN TXT "`+long[:255]+`" "`+long[255:]+`"` {
		t.Error(got)
	}
}
