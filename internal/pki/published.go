package pki

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"strings"
)

// isPublishedURL reports whether u is a URL of a CA's published file
// (PublishedURLs) under any base URL: its last path element is
// "<authority ID><ext>".
func isPublishedURL(u, authorityID, ext string) bool {
	i := strings.LastIndex(u, "/")
	return i >= 0 && strings.EqualFold(u[i+1:], authorityID+ext)
}

// Published are the addresses of what OpenKCA publishes for an issuer,
// for ReplacePublished; nil leaves the entries of that kind alone.
type Published struct {
	CRL  []string // as mirrors in one distribution point
	Cert []string // as caIssuers entries
	OCSP []string // as OCSP entries
}

// ReplacePublished updates a certificate's extensions to point at what
// OpenKCA publishes for its issuer, for a renewal: entries that name the
// same under any base URL are dropped, other entries are kept after the
// new ones. With nothing to add and nothing left, an extension goes.
func ReplacePublished(exts []pkix.Extension, authorityID string, p Published) ([]pkix.Extension, error) {
	crl, doCDP, doAIA := p.CRL, p.CRL != nil, p.Cert != nil || p.OCSP != nil
	own := ownOCSPURLs(exts, authorityID, p.OCSP)
	out := make([]pkix.Extension, 0, len(exts)+2)
	sawCDP, sawAIA := false, false
	for _, e := range exts {
		switch {
		case doCDP && e.Id.Equal(oidCRLDP):
			sawCDP = true
			v, err := replaceCDP(e.Value, authorityID, crl)
			if err != nil {
				return nil, err
			}
			if v != nil {
				out = append(out, pkix.Extension{Id: e.Id, Critical: e.Critical, Value: v})
			}
		case doAIA && e.Id.Equal(oidAIA):
			sawAIA = true
			v, err := replaceAIA(e.Value, authorityID, p, own)
			if err != nil {
				return nil, err
			}
			if v != nil {
				out = append(out, pkix.Extension{Id: e.Id, Critical: e.Critical, Value: v})
			}
		default:
			out = append(out, e)
		}
	}
	if doCDP && !sawCDP && len(crl) > 0 {
		v, err := replaceCDP(nil, authorityID, crl)
		if err != nil {
			return nil, err
		}
		out = append(out, pkix.Extension{Id: oidCRLDP, Value: v})
	}
	if doAIA && !sawAIA && len(p.Cert)+len(p.OCSP) > 0 {
		v, err := replaceAIA(nil, authorityID, p, own)
		if err != nil {
			return nil, err
		}
		out = append(out, pkix.Extension{Id: oidAIA, Value: v})
	}
	return out, nil
}

// replaceCDP returns the CRLDistributionPoints value with the mirrors
// first and the old distribution points that do not name the published
// CRL; nil when nothing is left.
func replaceCDP(old []byte, authorityID string, mirrors []string) ([]byte, error) {
	var body []byte
	if len(mirrors) > 0 {
		var names []asn1.RawValue
		for _, u := range mirrors {
			names = append(names, uriName(u))
		}
		dp, err := distributionPoint(names)
		if err != nil {
			return nil, err
		}
		body = append(body, dp...)
	}
	if old != nil {
		var dps []asn1.RawValue
		if _, err := asn1.Unmarshal(old, &dps); err != nil {
			return nil, err
		}
		for _, dp := range dps {
			if !publishedDP(dp, authorityID) {
				body = append(body, dp.FullBytes...)
			}
		}
	}
	if len(body) == 0 {
		return nil, nil
	}
	return seqOf(body)
}

// publishedDP reports whether a distribution point names nothing but the
// issuer's published CRL.
func publishedDP(dp asn1.RawValue, authorityID string) bool {
	var dpn asn1.RawValue
	if _, err := asn1.Unmarshal(dp.Bytes, &dpn); err != nil || dpn.Class != asn1.ClassContextSpecific || dpn.Tag != 0 {
		return false
	}
	var full asn1.RawValue
	if _, err := asn1.Unmarshal(dpn.Bytes, &full); err != nil || full.Tag != 0 {
		return false
	}
	n := 0
	for rest := full.Bytes; len(rest) > 0; n++ {
		var gn asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &gn); err != nil {
			return false
		}
		if gn.Class != asn1.ClassContextSpecific || gn.Tag != 6 || !isPublishedURL(string(gn.Bytes), authorityID, ".crl") {
			return false
		}
	}
	return n > 0
}

// replaceAIA returns the AuthorityInfoAccess value with p's OCSP and
// caIssuers entries first and the old entries except those they replace;
// nil when nothing is left. own are the addresses of OpenKCA's OCSP
// responder.
func replaceAIA(old []byte, authorityID string, p Published, own map[string]bool) ([]byte, error) {
	var body []byte
	for _, l := range []struct {
		method asn1.ObjectIdentifier
		urls   []string
	}{{oidOCSP, p.OCSP}, {oidCAIssuers, p.Cert}} {
		for _, u := range l.urls {
			b, err := asn1.Marshal(accessDescription{l.method, uriName(u)})
			if err != nil {
				return nil, err
			}
			body = append(body, b...)
		}
	}
	if old != nil {
		var ads []asn1.RawValue
		if _, err := asn1.Unmarshal(old, &ads); err != nil {
			return nil, err
		}
		for _, raw := range ads {
			var ad accessDescription
			if _, err := asn1.Unmarshal(raw.FullBytes, &ad); err == nil &&
				ad.Location.Class == asn1.ClassContextSpecific && ad.Location.Tag == 6 {
				u := string(ad.Location.Bytes)
				if p.Cert != nil && ad.Method.Equal(oidCAIssuers) && isPublishedURL(u, authorityID, ".crt") ||
					p.OCSP != nil && ad.Method.Equal(oidOCSP) && own[u] {
					continue
				}
			}
			body = append(body, raw.FullBytes...)
		}
	}
	if len(body) == 0 {
		return nil, nil
	}
	return seqOf(body)
}
