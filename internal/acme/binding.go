package acme

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/issuance"
)

// ParseBindingNames checks the names a binding key is limited to: host names,
// "*.suffix" for all names below one, "*" for every host name, IP addresses
// and networks. It returns them in their usual form, each once.
func ParseBindingNames(l []string) ([]string, error) {
	var out []string
	for _, s := range l {
		n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
		if a, err := netip.ParseAddr(n); err == nil {
			a = a.Unmap()
			n = netip.PrefixFrom(a, a.BitLen()).String()
		} else if p, err := netip.ParsePrefix(n); err == nil {
			n = p.Masked().String()
		} else if !issuance.ValidDomainPattern(n) {
			return nil, fmt.Errorf("%q is neither a host name nor a network", s)
		}
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out, nil
}

// BindingAllows reports whether an account whose binding key is limited to
// names may order n; without names it may order any.
func BindingAllows(names []string, n db.ACMEName) bool {
	if len(names) == 0 {
		return true
	}
	r := issuance.SANRules{Wildcards: true}
	for _, s := range names {
		if strings.Contains(s, "/") {
			r.IP.CIDRs = append(r.IP.CIDRs, s)
		} else {
			r.DNS.Patterns = append(r.DNS.Patterns, s)
		}
	}
	r.DNS.Enabled, r.IP.Enabled = len(r.DNS.Patterns) > 0, len(r.IP.CIDRs) > 0
	reason := "unknown"
	switch n.Type {
	case "dns":
		_, reason = r.CheckDNS(n.Value)
	case "ip":
		_, reason = r.CheckIP(n.Value)
	}
	return reason == ""
}
