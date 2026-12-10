package codec

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"strings"

	"github.com/mailsvb/openkca/internal/pki"
)

// Source describes how an object was stored in its file. Importers ignore
// it; the inspector shows it.
type Source struct {
	Encoding     string // PEM, DER, OpenSSH, RFC 4716, PuTTY, PVK, OpenPGP, XCA
	Label        string // the PEM block type
	Format       string // X.509, PKCS#10, CRL, PKCS#8, encrypted PKCS#8, PKCS#1, SEC1, DSA, SPKI, …
	Encryption   string // how the object was encrypted in the file, "" if not
	Container    int    // 1-based index into ProbeResult.Containers, 0 for none
	FriendlyName string // PKCS#12 bag attributes
	LocalKeyID   []byte
	// Raw is the object's own ASN.1 as stored (decrypted for traditional
	// encrypted PEM); nil for formats that are not ASN.1.
	Raw []byte
}

// Container is a file structure holding several objects.
type Container struct {
	Kind string // PKCS#12, PKCS#7
	Raw  []byte
}

// Params are Diffie-Hellman or EC domain parameters: they cannot be
// imported, but can be inspected.
type Params struct {
	Kind     string // DH, X9.42 DH, EC
	DER      []byte
	File     string
	Encoding string // PEM or DER
	Bits     int    // DH: size of the prime
	Curve    string // EC: the named curve
}

// DescribeParams fills Bits or Curve.
func (p *Params) describe() bool {
	switch p.Kind {
	case "EC":
		var oid asn1.ObjectIdentifier
		if rest, err := asn1.Unmarshal(p.DER, &oid); err == nil && len(rest) == 0 {
			p.Curve = pki.OIDDisplayName(oid.String())
			return true
		}
		var raw asn1.RawValue // explicit parameters
		if rest, err := asn1.Unmarshal(p.DER, &raw); err == nil && len(rest) == 0 {
			p.Curve = "explicit"
			return true
		}
	default:
		var dh struct {
			P, G *big.Int
			Rest []asn1.RawValue `asn1:"optional"`
		}
		if rest, err := asn1.Unmarshal(p.DER, &dh); err == nil && len(rest) == 0 && dh.P != nil && dh.P.Sign() > 0 {
			p.Bits = dh.P.BitLen()
			return true
		}
	}
	return false
}

// dhParamsDER recognizes DER DH parameters, SEQUENCE { p, g [, …] } with a
// prime of at least 512 bit, or EC parameters given as a named curve.
func dhParamsDER(der []byte) *Params {
	for _, kind := range []string{"EC", "DH"} {
		p := &Params{Kind: kind, DER: der, Encoding: "DER"}
		if !p.describe() || (kind == "DH" && p.Bits < 512) {
			continue
		}
		if kind == "EC" && p.Curve == "explicit" {
			continue
		}
		var x struct {
			P, G, Q *big.Int
			Rest    []asn1.RawValue `asn1:"optional"`
		}
		if kind == "DH" {
			if _, err := asn1.Unmarshal(der, &x); err == nil && x.Q != nil && x.Q.BitLen() > 64 {
				p.Kind = "X9.42 DH"
			}
		}
		return p
	}
	return nil
}

var (
	oidPBES2  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidScrypt = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11591, 4, 11}
)

// describePBE names the encryption of an EncryptedPrivateKeyInfo, like
// "PBES2 · PBKDF2 hmacWithSHA256, 600000 iterations · aes-256-cbc".
func describePBE(der []byte) string {
	var info struct {
		Algo pkix.AlgorithmIdentifier
		Data []byte
	}
	if _, err := asn1.Unmarshal(der, &info); err != nil {
		return ""
	}
	name := func(o asn1.ObjectIdentifier) string { return pki.OIDDisplayName(o.String()) }
	if !info.Algo.Algorithm.Equal(oidPBES2) {
		var p struct {
			Salt []byte
			Iter int
		}
		if _, err := asn1.Unmarshal(info.Algo.Parameters.FullBytes, &p); err == nil {
			return fmt.Sprintf("%s, %d iterations", name(info.Algo.Algorithm), p.Iter)
		}
		return name(info.Algo.Algorithm)
	}
	var p struct{ KDF, Enc pkix.AlgorithmIdentifier }
	if _, err := asn1.Unmarshal(info.Algo.Parameters.FullBytes, &p); err != nil {
		return "PBES2"
	}
	parts := []string{"PBES2"}
	switch {
	case p.KDF.Algorithm.Equal(oidPBKDF2):
		var k struct {
			Salt   []byte
			Iter   int
			KeyLen int                      `asn1:"optional"`
			PRF    pkix.AlgorithmIdentifier `asn1:"optional"`
		}
		if _, err := asn1.Unmarshal(p.KDF.Parameters.FullBytes, &k); err == nil {
			prf := "hmacWithSHA1"
			if k.PRF.Algorithm != nil {
				prf = name(k.PRF.Algorithm)
			}
			parts = append(parts, fmt.Sprintf("PBKDF2 %s, %d iterations", prf, k.Iter))
		} else {
			parts = append(parts, "PBKDF2")
		}
	case p.KDF.Algorithm.Equal(oidScrypt):
		var k struct {
			Salt    []byte
			N, R, P int
		}
		if _, err := asn1.Unmarshal(p.KDF.Parameters.FullBytes, &k); err == nil {
			parts = append(parts, fmt.Sprintf("scrypt N=%d r=%d p=%d", k.N, k.R, k.P))
		} else {
			parts = append(parts, "scrypt")
		}
	default:
		parts = append(parts, name(p.KDF.Algorithm))
	}
	parts = append(parts, name(p.Enc.Algorithm))
	return strings.Join(parts, " · ")
}

// opensshEncryption is the cipher of an openssh-key-v1 blob, "" if none.
func opensshEncryption(data []byte) string {
	if !bytes.HasPrefix(data, []byte(opensshMagic)) {
		return ""
	}
	r := &sshReader{b: data[len(opensshMagic):]}
	c, kdf := r.string(), r.string()
	if r.err != nil || c == "none" {
		return ""
	}
	return c + " · " + kdf
}

// pvkEncrypted reports whether a PVK file is encrypted.
func pvkEncrypted(data []byte) bool {
	return len(data) >= 16 && data[12]|data[13]|data[14]|data[15] != 0
}

// ppkInfo is the version and encryption of a PuTTY key.
func ppkInfo(data []byte) (version, enc string) {
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r", ""), "\n") {
		if h, _, ok := strings.Cut(line, ": "); ok && strings.HasPrefix(h, ppkPrefix) {
			version = "v" + strings.TrimPrefix(h, ppkPrefix)
		}
		if v, ok := strings.CutPrefix(line, "Encryption: "); ok && v != "none" {
			enc = v
		}
	}
	return version, enc
}
