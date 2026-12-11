package pki

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"slices"
	"strings"
	"testing"
)

func TestOIDRegistry(t *testing.T) {
	kinds := []string{"attribute", "extension", "eku", "signature", "curve", "policy", "other"}
	short := map[string]string{}
	for _, x := range OIDs() {
		if _, err := parseOID(x.OID); err != nil {
			t.Errorf("%s: %v", x.OID, err)
		}
		if !slices.Contains(kinds, x.Kind) {
			t.Errorf("%s: kind %q", x.OID, x.Kind)
		}
		if x.Short == "" && x.Long == "" {
			t.Errorf("%s: no name", x.OID)
		}
		// OIDByName takes the first match, so a short name must be unique.
		if k := strings.ToLower(x.Short); k != "" {
			if o, ok := short[k]; ok {
				t.Errorf("short name %q for %s and %s", x.Short, o, x.OID)
			}
			short[k] = x.OID
		}
	}
	for oid, kind := range map[string]string{
		"2.23.140.1.2.1":            "policy",
		"2.23.140.1.5.4.3":          "policy",
		"0.4.0.194112.1.2":          "policy",
		"1.3.6.1.5.5.7.3.22":        "eku",
		"1.3.6.1.4.1.11129.2.4.3":   "extension",
		"1.3.6.1.4.1.311.20.2":      "extension",
		"1.3.101.112":               "signature",
		"2.16.840.1.101.3.4.3.46":   "signature",
		"1.2.840.113549.1.1.4":      "signature",
		"1.2.392.200011.61.1.1.1.2": "other",
		"1.3.132.0.33":              "curve",
		"1.3.6.1.4.1.311.60.2.1.1":  "attribute",
	} {
		if x, ok := LookupOID(oid); !ok || x.Kind != kind {
			t.Errorf("%s: %+v, want kind %s", oid, x, kind)
		}
	}
	if x, _ := LookupOID("2.16.840.1.101.3.4.3.46"); x.Long != "HashSLH-DSA-SHAKE-256f-with-SHAKE256" {
		t.Errorf("HashSLH-DSA: %+v", x)
	}
	if x, _ := LookupOID("2.16.840.1.101.3.4.3.35"); x.Long != "HashSLH-DSA-SHA2-128s-with-SHA256" {
		t.Errorf("HashSLH-DSA: %+v", x)
	}
	if o, err := AttrOID("jurisdictionL"); err != nil || o.String() != "1.3.6.1.4.1.311.60.2.1.1" {
		t.Errorf("jurisdictionL: %v %v", o, err)
	}
}

func TestExtensionNamesFromRegistry(t *testing.T) {
	eku, _ := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 22}, {1, 2, 3, 4}})
	exts := DecodeExtensions([]pkix.Extension{
		{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Value: eku},
		{Id: asn1.ObjectIdentifier{2, 5, 29, 36}, Value: []byte{0x30, 0}},
		{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: []byte{5, 0}},
	})
	if got := exts[0].Lines; !slices.Equal(got, []string{"SSH Server", "1.2.3.4"}) {
		t.Errorf("EKU lines: %q", got)
	}
	if exts[1].Name != "X509v3 Policy Constraints" || exts[2].Name != "1.2.3.4" {
		t.Errorf("names: %q, %q", exts[1].Name, exts[2].Name)
	}
}
