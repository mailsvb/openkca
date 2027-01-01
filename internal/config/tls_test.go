package config

import (
	"crypto/tls"
	"reflect"
	"testing"
)

func TestTLSPolicy(t *testing.T) {
	for _, tt := range []struct {
		yaml string
		want TLSPolicy
	}{
		{"{}", TLSPolicy{MinVersion: tls.VersionTLS12}},
		{"{tls_min_version: 1.3}", TLSPolicy{MinVersion: tls.VersionTLS13}},
		{`{tls_min_version: "1.2", tls_cipher_suites: [tls_ecdhe_rsa_with_aes_256_gcm_sha384]}`,
			TLSPolicy{MinVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384}}},
		{"{tls_key_exchange: [SecP384r1MLKEM1024, p-384]}",
			TLSPolicy{MinVersion: tls.VersionTLS12, KeyExchanges: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.CurveP384}}},
		// Without a classic one TLS 1.2 is of no use.
		{"{tls_key_exchange: [X25519MLKEM768]}", TLSPolicy{MinVersion: tls.VersionTLS13, KeyExchanges: []tls.CurveID{tls.X25519MLKEM768}}},
	} {
		c, err := Parse([]byte("general: "+tt.yaml), t.TempDir())
		if err != nil {
			t.Errorf("%s: %v", tt.yaml, err)
		} else if !reflect.DeepEqual(c.General.TLSPolicy, tt.want) {
			t.Errorf("%s: %+v, want %+v", tt.yaml, c.General.TLSPolicy, tt.want)
		}
	}
}
