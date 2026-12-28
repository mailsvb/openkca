package pki

import (
	"crypto"
	"crypto/mldsa"
	"crypto/x509/pkix"
	"encoding/asn1"
	"strings"

	"github.com/cloudflare/circl/sign/slhdsa"
)

// OCSPPath is the path of the OCSP responder below a base URL.
const OCSPPath = "/ocsp"

// OCSPURLs returns the address of the OCSP responder (package ocspserver)
// below each base URL. It is the same for every CA: a request names the
// CA itself.
func OCSPURLs(baseURLs []string) []string {
	var out []string
	for _, b := range baseURLs {
		out = append(out, strings.TrimRight(b, "/")+OCSPPath)
	}
	return out
}

// OCSPKeySpec is the key a CA's OCSP responses are signed with: P-256,
// which every client knows, or for a CA with a post-quantum key one that
// keeps its protection. In place of SLH-DSA, whose signatures are large
// and slow to make, that is ML-DSA of the same category.
func OCSPKeySpec(ca crypto.PublicKey) KeySpec {
	switch k := ca.(type) {
	case *mldsa.PublicKey:
		return KeySpec{Type: "ML-DSA", Param: mldsaOf(k.Parameters()).Name}
	case *CompositePublicKey:
		return KeySpec{Type: "Composite", Param: k.Alg.Name}
	case slhdsa.PublicKey:
		name := slhdsaByID(k.ID).Name
		switch {
		case strings.Contains(name, "128"):
			return KeySpec{Type: "ML-DSA", Param: "ML-DSA-44"}
		case strings.Contains(name, "192"):
			return KeySpec{Type: "ML-DSA", Param: "ML-DSA-65"}
		}
		return KeySpec{Type: "ML-DSA", Param: "ML-DSA-87"}
	}
	return KeySpec{Type: "EC", Curve: "P-256"}
}

// CertSPKI returns a certificate's SubjectPublicKeyInfo.
func CertSPKI(der []byte) ([]byte, error) {
	c, err := ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return c.RawSubjectPublicKeyInfo, nil
}

// ownOCSPURLs returns the addresses of OpenKCA's OCSP responder that a
// certificate with exts may name: the current ones, and one below every
// base URL where it has the issuer's published CRL or certificate. Another
// OCSP server of the issuer's cannot be told from OpenKCA's by its address
// alone.
func ownOCSPURLs(exts []pkix.Extension, authorityID string, current []string) map[string]bool {
	own := map[string]bool{}
	for _, u := range current {
		own[u] = true
	}
	for _, e := range exts {
		if !e.Id.Equal(oidCRLDP) && !e.Id.Equal(oidAIA) {
			continue
		}
		for _, u := range uris(e.Value, 0) {
			if isPublishedURL(u, authorityID, ".crl") || isPublishedURL(u, authorityID, ".crt") {
				own[u[:strings.LastIndex(u, "/")]+OCSPPath] = true
			}
		}
	}
	return own
}

// uris returns every uniformResourceIdentifier in a CRL distribution
// points or authority information access value.
func uris(der []byte, depth int) []string {
	var out []string
	for len(der) > 0 && depth < 8 {
		var v asn1.RawValue
		rest, err := asn1.Unmarshal(der, &v)
		if err != nil {
			return out
		}
		switch {
		case v.IsCompound:
			out = append(out, uris(v.Bytes, depth+1)...)
		case v.Class == asn1.ClassContextSpecific && v.Tag == 6:
			out = append(out, string(v.Bytes))
		}
		der = rest
	}
	return out
}

// accessDescription is an entry of authorityInfoAccess.
type accessDescription struct {
	Method   asn1.ObjectIdentifier
	Location asn1.RawValue
}
