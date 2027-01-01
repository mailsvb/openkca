package config

import (
	"crypto/tls"
	"fmt"
	"slices"
	"strings"
)

// TLSPolicy is what clients may use to connect over HTTPS. Its zero value
// leaves everything to Go.
type TLSPolicy struct {
	MinVersion uint16 // tls.VersionTLS12 or later
	// CipherSuites are those of TLS 1.2, nil for Go's choice. Those of TLS
	// 1.3 cannot be chosen.
	CipherSuites []uint16
	KeyExchanges []tls.CurveID // nil for Go's choice
}

var tlsVersions = map[string]uint16{"1.2": tls.VersionTLS12, "1.3": tls.VersionTLS13}

// keyExchange is a way to agree on the keys of a connection.
type keyExchange struct {
	id  tls.CurveID
	pqc bool // works only with TLS 1.3
}

var keyExchanges = []keyExchange{
	{tls.X25519MLKEM768, true},
	{tls.SecP256r1MLKEM768, true},
	{tls.SecP384r1MLKEM1024, true},
	{tls.MLKEM1024, true},
	{tls.X25519, false},
	{tls.CurveP256, false},
	{tls.CurveP384, false},
	{tls.CurveP521, false},
}

// KeyExchanges returns all key exchanges the server can be set to.
func KeyExchanges() []tls.CurveID {
	var ids []tls.CurveID
	for _, k := range keyExchanges {
		ids = append(ids, k.id)
	}
	return ids
}

// name is how a setting calls the key exchange: curves as elsewhere in
// OpenKCA.
func (k keyExchange) name() string {
	return strings.Replace(k.id.String(), "CurveP", "P-", 1)
}

// policy reads tls_min_version, tls_cipher_suites and tls_key_exchange.
func (g *General) policy() (TLSPolicy, error) {
	p := TLSPolicy{MinVersion: tls.VersionTLS12}
	if v := strings.TrimSpace(g.TLSMinVersion); v != "" {
		if p.MinVersion = tlsVersions[v]; p.MinVersion == 0 {
			return p, fmt.Errorf(`general.tls_min_version: %q is not "1.2" or "1.3"`, v)
		}
	}
	classic := len(g.TLSKeyExchange) == 0
	for _, name := range g.TLSKeyExchange {
		i := slices.IndexFunc(keyExchanges, func(k keyExchange) bool { return strings.EqualFold(k.name(), strings.TrimSpace(name)) })
		if i < 0 {
			var all []string
			for _, k := range keyExchanges {
				all = append(all, k.name())
			}
			return p, fmt.Errorf("general.tls_key_exchange: %q is none of %s", name, strings.Join(all, ", "))
		}
		p.KeyExchanges = append(p.KeyExchanges, keyExchanges[i].id)
		classic = classic || !keyExchanges[i].pqc
	}
	only13 := ""
	switch {
	case p.MinVersion == tls.VersionTLS13:
		only13 = `general.tls_min_version is "1.3"`
	case !classic:
		// A TLS 1.2 client could not connect; this tells it why.
		only13 = "general.tls_key_exchange has only post-quantum names, which TLS 1.2 does not know"
		p.MinVersion = tls.VersionTLS13
	}
	for _, name := range g.TLSCipherSuites {
		id, err := cipherSuite(strings.TrimSpace(name))
		if err != nil {
			return p, fmt.Errorf("general.tls_cipher_suites: %w", err)
		}
		p.CipherSuites = append(p.CipherSuites, id)
	}
	if only13 != "" && len(p.CipherSuites) > 0 {
		return p, fmt.Errorf("general.tls_cipher_suites is for TLS 1.2 only and would do nothing, as %s: remove one of them", only13)
	}
	return p, nil
}

// cipherSuite finds a TLS 1.2 cipher suite by its name.
func cipherSuite(name string) (uint16, error) {
	var all []string
	for _, c := range tls.CipherSuites() {
		old := slices.Contains(c.SupportedVersions, tls.VersionTLS12)
		switch {
		case strings.EqualFold(c.Name, name) && old:
			return c.ID, nil
		case strings.EqualFold(c.Name, name):
			return 0, fmt.Errorf("%s belongs to TLS 1.3, whose cipher suites cannot be chosen: clients can always use all three", c.Name)
		case old:
			all = append(all, c.Name)
		}
	}
	for _, c := range tls.InsecureCipherSuites() {
		if strings.EqualFold(c.Name, name) {
			return 0, fmt.Errorf("%s is insecure and cannot be used", c.Name)
		}
	}
	return 0, fmt.Errorf("%q is none of %s", name, strings.Join(all, ", "))
}
