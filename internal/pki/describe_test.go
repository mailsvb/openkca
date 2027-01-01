package pki

import "testing"

func TestWeak(t *testing.T) {
	for _, tt := range []struct {
		spec KeySpec
		want bool
	}{
		{KeySpec{Type: "EC", Curve: "P-256"}, true},
		{KeySpec{Type: "EC", Curve: "brainpoolP256r1"}, true},
		{KeySpec{Type: "EC", Curve: "P-384"}, false},
		{KeySpec{Type: "EC", Curve: "brainpoolP384r1"}, false},
		{KeySpec{Type: "Ed25519"}, true},
		{KeySpec{Type: "Ed448"}, false},
		{KeySpec{Type: "RSA", Bits: 2048}, true},
		{KeySpec{Type: "RSA", Bits: 3072}, false},
		{KeySpec{Type: "ML-DSA", Param: "ML-DSA-44"}, false},
	} {
		k, err := GenerateKey(tt.spec)
		if err != nil {
			t.Fatal(err)
		}
		spki, err := MarshalPublicKey(k.Public())
		if err != nil {
			t.Fatal(err)
		}
		if got := DescribePublicKey(spki).Weak(); got != tt.want {
			t.Errorf("%+v: %t", tt.spec, got)
		}
	}
}
