package issuance

import (
	"strings"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/pki"
)

func TestEvaluateNames(t *testing.T) {
	now := time.Now().UTC()
	ca := testCA(t, now.Add(-time.Hour), now.AddDate(5, 0, 0))
	key := testKey(t, ecP256)
	cfg := testConfig()
	cfg.Subject.Rules = []DNRule{{Attr: "CN", Mode: ModeOptional}}
	cfg.SAN.Wildcards = true
	cfg.SAN.Max = 1
	cfg.SAN.CopyCN, cfg.SAN.CopySANToCN = true, true
	cfg.Profile.Ext.SubAltName = "DNS:fixed.example.com"

	eval := func(cfg Rules, subject []pki.DNAttr, csrSANs string, names ...string) (Decision, []Violation) {
		return EvaluateNames(cfg, ca, csrWith(t, key, subject, csrSANs, "sha256"), names, now)
	}
	// Exactly the names given: nothing copied, nothing fixed, no limit.
	d, vs := eval(cfg, nil, "DNS:other.example.com", "DNS:*.example.com", "DNS:a.example.com")
	if len(vs) > 0 || d.Ext.SubAltName != "DNS:*.example.com, DNS:a.example.com" {
		t.Errorf("names = %q, %v", d.Ext.SubAltName, vs)
	}
	if len(d.Subject) != 1 || d.Subject[0] != (pki.DNAttr{Name: "CN", Value: "a.example.com"}) {
		t.Errorf("subject = %v, want the first name that can be a CN", d.Subject)
	}
	cfg.SAN.CopySANToCN = false
	if d, vs := eval(cfg, nil, "", "DNS:a.example.com"); len(vs) > 0 || len(d.Subject) != 0 {
		t.Errorf("subject = %v, %v; want an empty one", d.Subject, vs)
	}
	// The rules still apply.
	if _, vs := eval(cfg, nil, "", "DNS:a.example.org"); len(vs) == 0 || !strings.Contains(vs[0].Reason, "not an allowed DNS name") {
		t.Errorf("violations = %v", vs)
	}
	if _, vs := eval(cfg, nil, ""); len(vs) != 1 {
		t.Errorf("no names: %v", vs)
	}
}

func TestCheckNames(t *testing.T) {
	s := testConfig().SAN
	if n, r := s.CheckDNS("A.Example.com."); n != "a.example.com" || r != "" {
		t.Errorf("CheckDNS = %q, %q", n, r)
	}
	if _, r := s.CheckDNS("*.example.com"); r == "" {
		t.Error("wildcard accepted while wildcards are off")
	}
	if _, r := s.CheckIP("10.0.0.1"); r == "" {
		t.Error("IP address accepted while they are off")
	}
}
