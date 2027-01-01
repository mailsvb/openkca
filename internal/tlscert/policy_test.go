package tlscert

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"net/http"
	"strings"
	"testing"

	"github.com/mailsvb/openkca/internal/config"
)

const (
	ecAES128  = tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
	ecAES256  = tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
	ecCBC     = tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
	rsaAES256 = tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
)

// TestPolicy: clients connect with what the configuration allows, over
// HTTP/2 where that works.
func TestPolicy(t *testing.T) {
	old := func(suites ...uint16) *tls.Config {
		return &tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: suites}
	}
	with := func(ids ...tls.CurveID) *tls.Config { return &tls.Config{CurvePreferences: ids} }
	only13 := config.TLSPolicy{MinVersion: tls.VersionTLS13}
	suites := config.TLSPolicy{CipherSuites: []uint16{ecAES256}}
	pq := config.TLSPolicy{MinVersion: tls.VersionTLS13, KeyExchanges: []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024}}
	for _, tt := range []struct {
		name   string
		policy config.TLSPolicy
		client *tls.Config
		want   string // protocols, cipher suite of TLS 1.2, key exchange; "" when refused
	}{
		{"default", config.TLSPolicy{}, &tls.Config{}, "TLS 1.3 HTTP/2.0 X25519MLKEM768"},
		{"default, old client", config.TLSPolicy{}, old(ecAES128), "TLS 1.2 HTTP/2.0 TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"},
		{"only 1.3", only13, &tls.Config{}, "TLS 1.3 HTTP/2.0"},
		{"only 1.3, old client", only13, old(), ""},
		{"suites", suites, old(ecAES128, ecAES256), "TLS 1.2 HTTP/1.1 TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"},
		{"suites, others", suites, old(ecAES128), ""},
		{"suites, TLS 1.3", suites, &tls.Config{}, "TLS 1.3 HTTP/2.0"},
		// HTTP/2 refuses this one, which the client may offer all the same.
		{"CBC", config.TLSPolicy{CipherSuites: []uint16{ecCBC}}, old(ecAES128, ecCBC), "TLS 1.2 HTTP/1.1 TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA"},
		{"post-quantum", pq, &tls.Config{}, "TLS 1.3 HTTP/2.0 X25519MLKEM768"},
		{"post-quantum, P-384", pq, with(tls.SecP384r1MLKEM1024), "TLS 1.3 HTTP/2.0 SecP384r1MLKEM1024"},
		{"post-quantum, classic client", pq, with(tls.X25519, tls.CurveP384), ""},
		{"post-quantum, old client", pq, old(), ""},
		{"pure ML-KEM", config.TLSPolicy{MinVersion: tls.VersionTLS13, KeyExchanges: []tls.CurveID{tls.MLKEM1024}}, with(config.KeyExchanges()...), "MLKEM1024"},
		{"classic", config.TLSPolicy{KeyExchanges: []tls.CurveID{tls.CurveP384}}, &tls.Config{}, "TLS 1.3 HTTP/2.0 CurveP384"},
		// The certificate's own curve need not be in the list.
		{"classic, old client", config.TLSPolicy{KeyExchanges: []tls.CurveID{tls.X25519}}, old(), "TLS 1.2 HTTP/2.0"},
	} {
		m, err := New(t.TempDir(), config.General{TLSPolicy: tt.policy})
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		tt.client.InsecureSkipVerify = true
		c := &http.Client{Transport: &http.Transport{TLSClientConfig: tt.client, ForceAttemptHTTP2: true}}
		res, err := c.Get("https://" + serve(t, m) + "/")
		if err != nil {
			if tt.want != "" {
				t.Errorf("%s: %v", tt.name, err)
			}
			continue
		}
		res.Body.Close()
		c.CloseIdleConnections()
		got := strings.Join([]string{tls.VersionName(res.TLS.Version), res.Proto, tls.CipherSuiteName(res.TLS.CipherSuite), res.TLS.CurveID.String()}, " ")
		for _, s := range strings.Fields(strings.NewReplacer("TLS 1.", "TLS\u00a01.").Replace(tt.want + " ")) {
			if !strings.Contains(got, strings.ReplaceAll(s, "\u00a0", " ")) {
				t.Errorf("%s: got %s, want %s", tt.name, got, tt.want)
			}
		}
		if tt.want == "" {
			t.Errorf("%s: connected with %s", tt.name, got)
		}
	}
}

// TestSuitesFit: there is a cipher suite for the certificate.
func TestSuitesFit(t *testing.T) {
	w := newWorld(t)
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := files{t, t.TempDir()}
	web := issue(t, "web rsa", k, w.root, nil)
	withRSA := config.General{TLSCert: f.certs("rsa.pem", web), TLSKey: f.key("rsa.key", web, "")}
	for _, tt := range []struct {
		name  string
		g     config.General
		suite uint16
		want  string
	}{
		{"self-issued", config.General{}, ecAES256, ""},
		{"self-issued, RSA suite", config.General{}, rsaAES256, "the self-issued certificate, which needs a TLS_ECDHE_ECDSA_"},
		{"RSA", withRSA, rsaAES256, ""},
		{"RSA, ECDSA suite", withRSA, ecAES256, "general.tls_cert, which needs a TLS_ECDHE_RSA_"},
		{"ECDSA", w.general(), ecAES256, ""},
		{"ECDSA, RSA suite", w.general(), rsaAES256, "which needs a TLS_ECDHE_ECDSA_"},
	} {
		tt.g.TLSPolicy.CipherSuites = []uint16{tt.suite}
		_, err := New(t.TempDir(), tt.g)
		for _, err := range []error{err, Check(tt.g).Err} {
			if (err == nil) != (tt.want == "") || !strings.Contains(errText(err), tt.want) {
				t.Errorf("%s: %v, want %q", tt.name, err, tt.want)
			}
		}
	}
}
