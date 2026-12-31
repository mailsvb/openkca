// Package tlscert has the certificates OpenKCA itself serves HTTPS with:
// a configured one or the self-issued one, and next to it an ML-DSA
// certificate for the clients that can check it.
package tlscert

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/mailsvb/openkca/internal/codec"
	"github.com/mailsvb/openkca/internal/config"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
)

// maxFile is the largest certificate or key file read, in bytes.
const maxFile = 4 << 20

// pair is a certificate for HTTPS with its key.
type pair struct {
	cert *tls.Certificate // the leaf and what is sent along
	// cas are the other certificates of the files. path are those from the
	// leaf's CA up, as far as there are any.
	cas, path []*x509.Certificate
	// until is when the first certificate that is sent expires.
	until time.Time
	// faults are why clients will refuse it, though it can be served.
	faults []error
}

// file reads a configured file. Its path can begin with systemd's folder of
// credentials, as that of a password.
func file(name string) ([]byte, error) {
	path, err := config.Secret{File: name}.Path()
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err == nil && len(b) > maxFile {
		err = fmt.Errorf("%s is too large", path)
	}
	return b, err
}

// read returns the certificates and private keys (PKCS#8) of the file of a
// setting, such as "cert", in any format OpenKCA imports.
func read(f config.CertFiles, key, name string, pw config.Secret) (certs []*x509.Certificate, keys [][]byte, err error) {
	where := "general." + f.Prefix + key
	b, err := file(name)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", where, err)
	}
	if pw.Value != "" && pw.File != "" {
		return nil, nil, fmt.Errorf("%s_pw and %s_pw_file exclude each other", where, where)
	}
	secret, err := pw.Read()
	if err != nil {
		return nil, nil, fmt.Errorf("%s_pw_file: %w", where, err)
	}
	defer clear(secret)
	r := codec.Probe(filepath.Base(name), b, codec.ProbeOptions{Password: secret})
	switch {
	case r.NeedPassword && len(secret) == 0:
		return nil, nil, fmt.Errorf("%s: %s is protected by a password: set %s%s_pw", where, name, f.Prefix, key)
	case r.NeedPassword || r.PasswordWrong:
		return nil, nil, fmt.Errorf("%s: the password of %s is wrong", where, name)
	}
	for _, o := range r.Objects {
		switch {
		case o.Type == db.TypeCert:
			c, err := pki.ParseCertificate(o.DER)
			if err != nil {
				return nil, nil, fmt.Errorf("%s: %s: %w", where, name, err)
			}
			certs = append(certs, c)
		case o.Type == db.TypeKey && o.Private != nil:
			keys = append(keys, o.Private)
		}
	}
	return certs, keys, nil
}

// load reads the files of a certificate for HTTPS and checks that it can be
// served: with an ML-DSA key when pqc, else with one every client knows.
func load(f config.CertFiles, pqc bool, now time.Time) (*pair, error) {
	name := func(key string) string { return "general." + f.Prefix + key }
	if f.Cert == "" {
		return nil, fmt.Errorf("%s is missing, although other %s* settings are there", name("cert"), f.Prefix)
	}
	certs, keys, err := read(f, "cert", f.Cert, f.CertPW)
	if err != nil {
		return nil, err
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("%s: %s has no certificate", name("cert"), f.Cert)
	}
	keyFile, keySetting := f.Cert, "cert"
	if f.Key != "" {
		keyFile, keySetting = f.Key, "key"
		if _, keys, err = read(f, "key", f.Key, f.KeyPW); err != nil {
			return nil, err
		}
	}
	if len(keys) == 0 && f.Key == "" {
		return nil, fmt.Errorf("%s is missing: %s has no private key", name("key"), f.Cert)
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%s: %s has no private key", name("key"), f.Key)
	}
	p := &pair{}
	for _, der := range keys {
		key, err := pki.ParsePKCS8(der)
		clear(der)
		if err != nil || p.cert != nil {
			continue
		}
		pub, ok := key.Public().(interface{ Equal(crypto.PublicKey) bool })
		if !ok {
			continue
		}
		for i, c := range certs {
			if c.PublicKey != nil && pub.Equal(c.PublicKey) {
				p.cert = &tls.Certificate{PrivateKey: key, Leaf: c}
				certs = slices.Delete(slices.Clone(certs), i, i+1)
				break
			}
		}
	}
	if p.cert == nil {
		return nil, fmt.Errorf("%s: the private key in %s belongs to none of the certificates in %s", name(keySetting), keyFile, f.Cert)
	}
	leaf := p.cert.Leaf
	if err := checkKey(leaf, pqc); err != nil {
		return nil, fmt.Errorf("%s: %w", name("cert"), err)
	}
	var ca []*x509.Certificate
	if f.CA != "" {
		// A private key in it is of no use here.
		var unused [][]byte
		if ca, unused, err = read(f, "ca", f.CA, f.CAPW); err != nil {
			return nil, err
		}
		for _, der := range unused {
			clear(der)
		}
		if len(ca) == 0 {
			return nil, fmt.Errorf("%s: %s has no certificate", name("ca"), f.CA)
		}
	}
	p.cas = append(certs, ca...)
	p.chain(nil, now)

	fault := func(format string, args ...any) { p.faults = append(p.faults, fmt.Errorf(format, args...)) }
	switch {
	case now.After(leaf.NotAfter):
		fault("%s: the certificate expired on %s", name("cert"), leaf.NotAfter.Format(time.DateOnly))
	case now.Before(leaf.NotBefore):
		fault("%s: the certificate is not valid before %s", name("cert"), leaf.NotBefore.Format(time.DateTime))
	}
	if len(leaf.DNSNames)+len(leaf.IPAddresses) == 0 {
		fault("%s: the certificate names no DNS name and no IP address", name("cert"))
	}
	if len(leaf.ExtKeyUsage)+len(leaf.UnknownExtKeyUsage) > 0 &&
		!slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny) {
		fault("%s: the certificate is not for servers (extended key usage)", name("cert"))
	}
	if len(ca) > 0 && !slices.ContainsFunc(append(p.path, leaf), func(c *x509.Certificate) bool {
		return slices.ContainsFunc(ca, c.Equal)
	}) {
		why := "issued the certificate"
		if slices.ContainsFunc(ca, func(c *x509.Certificate) bool { return now.After(c.NotAfter) }) {
			why += " and is still valid"
		}
		fault("%s: no CA in %s %s", name("ca"), f.CA, why)
	}
	return p, nil
}

// checkKey checks that Go can serve HTTPS with the certificate's key, and
// that it is of the right kind.
func checkKey(c *x509.Certificate, pqc bool) error {
	kind := "a key that HTTPS cannot use"
	switch k := c.PublicKey.(type) {
	case *mldsa.PublicKey:
		if pqc {
			return nil
		}
		return errors.New("the certificate has an ML-DSA key, which many clients cannot check: it belongs in tls_pqc_cert")
	case *rsa.PublicKey:
		if !pqc {
			return nil
		}
		kind = "an RSA key"
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() && k.Curve != elliptic.P521() {
			break
		}
		if !pqc {
			return nil
		}
		kind = "an ECDSA key"
	case ed25519.PublicKey:
		if !pqc {
			return nil
		}
		kind = "an Ed25519 key"
	}
	if pqc {
		return fmt.Errorf("the certificate has %s, not one with ML-DSA", kind)
	}
	return fmt.Errorf("the certificate has %s", kind)
}

// chain finds the CAs above the certificate among those of the files and
// more, and sets what is sent along: them without a root, which clients
// have, and then what else is in the files.
func (p *pair) chain(more []*x509.Certificate, now time.Time) {
	pool := slices.Concat(p.cas, more)
	pool = slices.DeleteFunc(pool, func(c *x509.Certificate) bool { return now.After(c.NotAfter) })
	p.path = nil
	for c := p.cert.Leaf; !selfSigned(c); {
		var next *x509.Certificate
		for _, ca := range pool {
			if ca.Equal(p.cert.Leaf) || slices.ContainsFunc(p.path, ca.Equal) || !issued(ca, c) {
				continue
			}
			// One issued by another CA leads further than the root itself:
			// that is what a cross certificate is for.
			if next == nil || selfSigned(next) && !selfSigned(ca) {
				next = ca
			}
		}
		if next == nil {
			break
		}
		p.path = append(p.path, next)
		c = next
	}
	p.cert.Certificate = [][]byte{p.cert.Leaf.Raw}
	p.until = p.cert.Leaf.NotAfter
	for i, c := range slices.Concat(p.path, p.cas) {
		if selfSigned(c) || slices.ContainsFunc(p.cert.Certificate, func(der []byte) bool { return bytes.Equal(der, c.Raw) }) {
			continue
		}
		p.cert.Certificate = append(p.cert.Certificate, c.Raw)
		if i < len(p.path) && c.NotAfter.Before(p.until) {
			p.until = c.NotAfter
		}
	}
}

// selfSigned reports whether a certificate is that of a root.
func selfSigned(c *x509.Certificate) bool {
	return bytes.Equal(c.RawSubject, c.RawIssuer) && (len(c.AuthorityKeyId) == 0 || bytes.Equal(c.AuthorityKeyId, c.SubjectKeyId))
}

// issued reports whether the CA certificate ca issued c.
func issued(ca, c *x509.Certificate) bool {
	if !bytes.Equal(ca.RawSubject, c.RawIssuer) ||
		len(ca.SubjectKeyId) > 0 && len(c.AuthorityKeyId) > 0 && !bytes.Equal(ca.SubjectKeyId, c.AuthorityKeyId) {
		return false
	}
	return (ca.IsCA || !ca.BasicConstraintsValid) && pki.CheckCertSignature(ca, c) == nil
}

// anchor names the CA a client has to trust: the issuer and its key
// identifier in the last certificate below it.
func (p *pair) anchor() (issuer, keyID []byte) {
	last := p.cert.Leaf
	for _, c := range p.path {
		if selfSigned(c) {
			return c.RawSubject, c.SubjectKeyId
		}
		last = c
	}
	return last.RawIssuer, last.AuthorityKeyId
}

// crossed reports whether a client that trusts only the CA of the classic
// certificate can check p, too.
func (p *pair) crossed(classic *pair) bool {
	if selfSigned(classic.cert.Leaf) || selfSigned(p.cert.Leaf) {
		return false
	}
	a, aID := p.anchor()
	b, bID := classic.anchor()
	return bytes.Equal(a, b) && (len(aID) == 0 || len(bID) == 0 || bytes.Equal(aID, bID))
}
