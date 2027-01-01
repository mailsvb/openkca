package tlscert

import (
	"crypto/rsa"
	"crypto/tls"
	"fmt"
	"slices"
	"strings"
)

// TLSConfig returns what an HTTPS server with these certificates needs: the
// certificates, and what g says clients may use.
func (m *Manager) TLSConfig(auth tls.ClientAuthType) *tls.Config {
	p := m.g.TLSPolicy
	c := &tls.Config{MinVersion: max(p.MinVersion, tls.VersionTLS12), CurvePreferences: p.KeyExchanges,
		GetCertificate: m.GetCertificate, ClientAuth: auth}
	if len(p.CipherSuites) == 0 {
		return c
	}
	// HTTP/2 refuses to start without one of two cipher suites, and
	// connections with others. Clients of TLS 1.2, the only ones the list is
	// for, therefore get HTTP/1.1.
	old := c.Clone()
	old.MaxVersion = tls.VersionTLS12
	old.CipherSuites = p.CipherSuites
	old.NextProtos = []string{"http/1.1"}
	c.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if slices.Contains(hello.SupportedVersions, tls.VersionTLS13) {
			return nil, nil
		}
		return old, nil
	}
	return c
}

// checkSuites checks that the configured cipher suites have one for the
// certificate, which clients of TLS 1.2 need. c is nil for the self-issued
// one, and name is how the error calls it.
func checkSuites(suites []uint16, c *tls.Certificate, name string) error {
	if len(suites) == 0 {
		return nil
	}
	kind := "ECDSA" // also for Ed25519
	if c != nil {
		if _, ok := c.Leaf.PublicKey.(*rsa.PublicKey); ok {
			kind = "RSA"
		}
	}
	if slices.ContainsFunc(suites, func(id uint16) bool { return strings.Contains(tls.CipherSuiteName(id), "_"+kind+"_") }) {
		return nil
	}
	return fmt.Errorf("general.tls_cipher_suites: none of them works with %s, which needs a TLS_ECDHE_%s_… cipher suite", name, kind)
}
