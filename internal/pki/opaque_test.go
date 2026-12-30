package pki

import (
	"crypto"
	"io"
	"strings"
	"testing"
)

// opaqueSigner is a key that is not in OpenKCA's hands: only its public key
// and Sign are known.
type opaqueSigner struct{ key crypto.Signer }

func (o opaqueSigner) Public() crypto.PublicKey { return o.key.Public() }

func (o opaqueSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return o.key.Sign(r, digest, opts)
}

// TestOpaqueSigner signs with every key type through a signer whose Go type
// says nothing about the key; the result must be the same algorithm as with
// the key itself.
func TestOpaqueSigner(t *testing.T) {
	for _, spec := range allKeySpecs(t) {
		if spec.Type == "SLH-DSA" && spec.Param != "SLH-DSA-SHA2-128f" {
			continue // slow, and all take the same path
		}
		t.Run(specName(spec), func(t *testing.T) {
			key, err := GenerateKey(spec)
			if err != nil {
				t.Fatal(err)
			}
			o := opaqueSigner{key}
			if a, b := KeyAlgorithm(key), KeyAlgorithm(o); a != b {
				t.Errorf("algorithm %q, opaque %q", a, b)
			}
			if CanSign(key) != CanSign(o) {
				t.Fatalf("CanSign: %t, opaque %t", CanSign(key), CanSign(o))
			}
			hashes := []string{HashAuto}
			if spec.Type == "RSA" || spec.Type == "RSA-PSS" || spec.Type == "EC" { // the others ignore the choice
				hashes = append(hashes, "sha384", "sha512-pss")
			}
			for _, hash := range hashes {
				want, err := signatureScheme(key, hash)
				if !CanSign(key) {
					_, oerr := signatureScheme(o, hash)
					if err == nil || oerr == nil || oerr.Error() != err.Error() || !strings.Contains(oerr.Error(), "cannot sign") {
						t.Fatalf("%s: %v, opaque %v", hash, err, oerr)
					}
					continue
				}
				if err != nil {
					t.Fatal(err)
				}
				ca, _ := selfSigned(t, o, "opaque", hash)
				if err := CheckCertSignature(ca, ca); err != nil {
					t.Fatalf("%s: %v", hash, err)
				}
				if got := SignatureAlgorithmName(ca.Raw); got != sigAlgName(want.id) {
					t.Errorf("%s: signed with %s, want %s", hash, got, sigAlgName(want.id))
				}
			}
		})
	}
}
