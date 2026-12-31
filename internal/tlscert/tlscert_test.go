package tlscert

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/codec"
	"github.com/mailsvb/openkca/internal/config"
	"github.com/mailsvb/openkca/internal/pkcs12"
)

// entity is a certificate with its key.
type entity struct {
	crt *x509.Certificate
	key crypto.Signer
}

func ecKey(t testing.TB) crypto.Signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func pqKey(t testing.TB) crypto.Signer {
	t.Helper()
	k, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	return k
}

var serial int64

// issue makes a certificate for a key; ca nil signs it with its own.
func issue(t testing.TB, name string, key crypto.Signer, ca *entity, change func(*x509.Certificate)) *entity {
	t.Helper()
	serial++
	now := time.Now()
	c := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(48 * time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature}
	if strings.Contains(name, "CA") {
		c.IsCA, c.KeyUsage = true, x509.KeyUsageCertSign
	} else {
		c.DNSNames, c.IPAddresses = []string{"localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)}
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	if change != nil {
		change(c)
	}
	parent, signer := c, key
	if ca != nil {
		parent, signer = ca.crt, ca.key
	}
	der, err := x509.CreateCertificate(rand.Reader, c, parent, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	crt, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &entity{crt, key}
}

type files struct {
	t   testing.TB
	dir string
}

func (f files) write(name string, b []byte) string {
	f.t.Helper()
	path := filepath.Join(f.dir, name)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		f.t.Fatal(err)
	}
	return path
}

func (f files) certs(name string, l ...*entity) string {
	var b []byte
	for _, e := range l {
		b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.crt.Raw})...)
	}
	return f.write(name, b)
}

func (f files) key(name string, e *entity, pw string) string {
	f.t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(e.key)
	if err != nil {
		f.t.Fatal(err)
	}
	if pw == "" {
		return f.write(name, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	}
	b, err := codec.PKCS8PEM(der, []byte(pw))
	if err != nil {
		f.t.Fatal(err)
	}
	return f.write(name, b)
}

func (f files) p12(name, pw string, e *entity, more ...*entity) string {
	f.t.Helper()
	key, err := x509.MarshalPKCS8PrivateKey(e.key)
	if err != nil {
		f.t.Fatal(err)
	}
	bags := []pkcs12.Bag{{DER: e.crt.Raw}}
	for _, c := range more {
		bags = append(bags, pkcs12.Bag{DER: c.crt.Raw})
	}
	b, err := codec.PKCS12(key, bags, pw, "", 0)
	if err != nil {
		f.t.Fatal(err)
	}
	return f.write(name, b)
}

// world has a classic and an ML-DSA CA and what they issued.
type world struct {
	files
	root, pqRoot, cross, web, pq *entity
}

func newWorld(t testing.TB) *world {
	w := &world{files: files{t, t.TempDir()}}
	w.root = issue(t, "Classic CA", ecKey(t), nil, nil)
	w.pqRoot = issue(t, "PQ CA", pqKey(t), nil, nil)
	w.cross = issue(t, "PQ CA", w.pqRoot.key, w.root, nil)
	w.web = issue(t, "web", ecKey(t), w.root, nil)
	w.pq = issue(t, "web pq", pqKey(t), w.pqRoot, nil)
	return w
}

// general is a configuration with both, the ML-DSA one with the cross
// certificate.
func (w *world) general() config.General {
	return config.General{TLSCert: w.certs("web.pem", w.web), TLSKey: w.key("web.key", w.web, ""), TLSCA: w.certs("ca.pem", w.root),
		TLSPQCCert: w.certs("pq.pem", w.pq), TLSPQCKey: w.key("pq.key", w.pq, ""), TLSPQCCA: w.certs("pqca.pem", w.pqRoot, w.cross)}
}

func TestCheck(t *testing.T) {
	w := newWorld(t)
	now := time.Now()
	withKey := func(e *entity, key crypto.Signer) *entity { return &entity{e.crt, key} }
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	both := append([]byte{}, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: w.web.crt.Raw})...)
	keyPEM, _ := os.ReadFile(w.key("x.key", w.web, ""))
	both = append(both, keyPEM...)
	enc := w.key("enc.key", w.web, "secret")
	p12 := w.p12("web.p12", "secret", w.web, w.root)
	pwFile := w.write("pw", []byte("secret\n"))
	n := 0
	single := func(e *entity) config.General {
		n++
		return config.General{TLSCert: w.certs(fmt.Sprintf("s%d.pem", n), e), TLSKey: w.key(fmt.Sprintf("s%d.key", n), e, "")}
	}
	with := func(g config.General, change func(*config.General)) config.General { change(&g); return g }
	for name, tt := range map[string]struct {
		g            config.General
		err, fault   string // parts of what is said
		pqc          string
		unconfigured bool
	}{
		"nothing":              {unconfigured: true},
		"PEM":                  {g: single(w.web)},
		"PEM with the key":     {g: config.General{TLSCert: w.write("both.pem", both)}},
		"RSA":                  {g: single(issue(t, "rsa", rsaKey, w.root, nil))},
		"self-signed":          {g: single(issue(t, "self", ecKey(t), nil, nil))},
		"PKCS#12":              {g: config.General{TLSCert: p12, TLSCertPW: "secret"}},
		"PKCS#12, file":        {g: config.General{TLSCert: p12, TLSCertPWFile: pwFile}},
		"encrypted key":        {g: config.General{TLSCert: w.certs("web.pem", w.web), TLSKey: enc, TLSKeyPW: "secret"}},
		"with CA":              {g: with(single(w.web), func(g *config.General) { g.TLSCA = w.certs("ca.pem", w.root) })},
		"with CA PKCS#12":      {g: with(single(w.web), func(g *config.General) { g.TLSCA, g.TLSCAPW = w.p12("ca.p12", "ca", w.root), "ca" })},
		"no password":          {g: config.General{TLSCert: p12}, err: "set tls_cert_pw"},
		"wrong password":       {g: config.General{TLSCert: p12, TLSCertPW: "x"}, err: "the password of "},
		"wrong key password":   {g: config.General{TLSCert: w.certs("web.pem", w.web), TLSKey: enc, TLSKeyPW: "x"}, err: "general.tls_key: the password"},
		"two passwords":        {g: config.General{TLSCert: p12, TLSCertPW: "secret", TLSCertPWFile: pwFile}, err: "exclude each other"},
		"no password file":     {g: config.General{TLSCert: p12, TLSCertPWFile: "/nowhere"}, err: "general.tls_cert_pw_file"},
		"wrong CA password":    {g: with(single(w.web), func(g *config.General) { g.TLSCA, g.TLSCAPW = w.p12("ca.p12", "ca", w.root), "x" }), err: "general.tls_ca: the password"},
		"missing file":         {g: config.General{TLSCert: "/nowhere.pem", TLSKey: enc}, err: "/nowhere.pem"},
		"no key":               {g: config.General{TLSCert: w.certs("web.pem", w.web)}, err: "general.tls_key is missing"},
		"certificate as key":   {g: config.General{TLSCert: w.certs("web.pem", w.web), TLSKey: w.certs("web.pem", w.web)}, err: "has no private key"},
		"key as certificate":   {g: config.General{TLSCert: enc, TLSKey: enc}, err: "password"},
		"only a CA":            {g: config.General{TLSCA: w.p12("ca.p12", "ca", w.root), TLSCAPW: "ca"}, err: "general.tls_cert is missing"},
		"only a password":      {g: config.General{TLSKeyPW: "x"}, err: "general.tls_cert is missing"},
		"another key":          {g: single(withKey(w.web, ecKey(t))), err: "belongs to none"},
		"empty CA file":        {g: with(single(w.web), func(g *config.General) { g.TLSCA = w.write("empty", nil) }), err: "general.tls_ca"},
		"P-224":                {g: single(issue(t, "p224", p224, w.root, nil)), err: "HTTPS cannot use"},
		"ML-DSA as classic":    {g: single(w.pq), err: "belongs in tls_pqc_cert"},
		"another CA":           {g: with(single(w.web), func(g *config.General) { g.TLSCA = w.certs("pqca.pem", w.pqRoot) }), fault: "no CA in"},
		"expired":              {g: single(issue(t, "old", ecKey(t), w.root, func(c *x509.Certificate) { c.NotAfter = now.Add(-time.Minute) })), fault: "expired on"},
		"not yet":              {g: single(issue(t, "new", ecKey(t), w.root, func(c *x509.Certificate) { c.NotBefore = now.Add(time.Hour) })), fault: "not valid before"},
		"no names":             {g: single(issue(t, "none", ecKey(t), w.root, func(c *x509.Certificate) { c.DNSNames, c.IPAddresses = nil, nil })), fault: "no DNS name"},
		"for clients":          {g: single(issue(t, "client", ecKey(t), w.root, func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} })), fault: "not for servers"},
		"both":                 {g: w.general()},
		"both, classic as PQC": {g: with(w.general(), func(g *config.General) { g.TLSPQCCert, g.TLSPQCKey = g.TLSCert, g.TLSKey }), pqc: "not one with ML-DSA"},
		"no cross certificate": {g: with(w.general(), func(g *config.General) { g.TLSPQCCA = w.certs("pqonly.pem", w.pqRoot) }), pqc: "cross certificate"},
		"allowed without": {g: with(w.general(), func(g *config.General) {
			g.TLSPQCCA, g.TLSPQCWithoutCross = w.certs("pqonly.pem", w.pqRoot), true
		})},
		"PQC next to self-issued": {g: with(w.general(), func(g *config.General) { g.TLSCert, g.TLSKey, g.TLSCA = "", "", "" }), pqc: "cross certificate"},
		"broken PQC":              {g: with(w.general(), func(g *config.General) { g.TLSPQCKey = "/nowhere" }), pqc: "general.tls_pqc_key"},
		// The classic root is not in the files: the names tell.
		"cross without the root": {g: with(w.general(), func(g *config.General) { g.TLSCA = "" })},
		"cross only": {g: with(w.general(), func(g *config.General) {
			g.TLSCA, g.TLSPQCCA = "", w.certs("crossonly.pem", w.cross)
		})},
		"expired cross": {g: with(w.general(), func(g *config.General) {
			g.TLSPQCCA = w.certs("oldcross.pem", w.pqRoot, issue(t, "PQ CA", w.pqRoot.key, w.root, func(c *x509.Certificate) { c.NotAfter = now.Add(-time.Minute) }))
		}), pqc: "cross certificate"},
		"cross by a stranger": {g: with(w.general(), func(g *config.General) {
			g.TLSPQCCA = w.certs("fake.pem", w.pqRoot, issue(t, "PQ CA", w.pqRoot.key, issue(t, "Other CA", ecKey(t), nil, nil), nil))
		}), pqc: "cross certificate"},
		"ML-DSA key from the classic CA": {g: with(w.general(), func(g *config.General) {
			e := issue(t, "mixed", pqKey(t), w.root, nil)
			g.TLSPQCCert, g.TLSPQCKey, g.TLSPQCCA = w.certs("mixed.pem", e), w.key("mixed.key", e, ""), ""
		})},
	} {
		r := Check(tt.g)
		var faults []string
		for _, err := range r.Faults {
			faults = append(faults, err.Error())
		}
		said := func(what string, err error, want string) {
			if (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %s %v, want %q", name, what, err, want)
			}
		}
		said("error", r.Err, tt.err)
		said("PQC", r.PQC, tt.pqc)
		if all := strings.Join(faults, "; "); (all == "") != (tt.fault == "") || !strings.Contains(all, tt.fault) {
			t.Errorf("%s: faults %q, want %q", name, all, tt.fault)
		}
		if r.Configured == tt.unconfigured || r.Valid() != (tt.err == "" && tt.fault == "") {
			t.Errorf("%s: %+v", name, r)
		}
		if strings.Contains(strings.Join(faults, "")+errText(r.Err), "secret") {
			t.Errorf("%s: says the password", name)
		}
	}
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// serve serves HTTPS with a manager's certificates.
func serve(t *testing.T, m *Manager) string {
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello") }))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	ln := s.Listener
	hs := &http.Server{Handler: s.Config.Handler, ErrorLog: s.Config.ErrorLog,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: m.GetCertificate}}
	go hs.ServeTLS(ln, "", "")
	t.Cleanup(func() { hs.Close() })
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return net.JoinHostPort("localhost", port)
}

// get connects and returns the name of the certificate it got.
func get(addr, name string, version uint16, trusted ...*entity) (string, error) {
	pool := x509.NewCertPool()
	for _, e := range trusted {
		pool.AddCert(e.crt)
	}
	c, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: pool, ServerName: name, MaxVersion: version})
	if err != nil {
		return "", err
	}
	defer c.Close()
	return c.ConnectionState().PeerCertificates[0].Subject.CommonName, nil
}

// TestServe: each client gets a certificate it can check.
func TestServe(t *testing.T) {
	w := newWorld(t)
	g := w.general()
	m, err := New(t.TempDir(), g)
	if err != nil {
		t.Fatal(err)
	}
	addr := serve(t, m)
	for _, tt := range []struct {
		name    string
		version uint16
		trusted []*entity
		want    string
	}{
		{"trusts the classic CA", tls.VersionTLS13, []*entity{w.root}, "web pq"},
		{"trusts the ML-DSA CA", tls.VersionTLS13, []*entity{w.pqRoot}, "web pq"},
		{"trusts both", tls.VersionTLS13, []*entity{w.root, w.pqRoot}, "web pq"},
		{"TLS 1.2", tls.VersionTLS12, []*entity{w.root}, "web"},
	} {
		if got, err := get(addr, "localhost", tt.version, tt.trusted...); err != nil || got != tt.want {
			t.Errorf("%s: %q %v, want %q", tt.name, got, err, tt.want)
		}
	}
	// A client that cannot check ML-DSA: by the signatures it lists.
	hello := &tls.ClientHelloInfo{ServerName: "localhost", SupportedVersions: []uint16{tls.VersionTLS13},
		SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.PSSWithSHA256}, SupportedCurves: []tls.CurveID{tls.X25519, tls.CurveP256}}
	for scheme, want := range map[tls.SignatureScheme]string{tls.ECDSAWithP384AndSHA384: "web", tls.MLDSA44: "web", tls.MLDSA65: "web pq"} {
		h := *hello
		h.SignatureSchemes = append([]tls.SignatureScheme{scheme}, h.SignatureSchemes...)
		if c, err := m.GetCertificate(&h); err != nil || c.Leaf.Subject.CommonName != want {
			t.Errorf("%v: %v %v", scheme, c.Leaf.Subject, err)
		}
	}
	// One that asks for a name only the other certificate has.
	hello.SignatureSchemes = append(hello.SignatureSchemes, tls.MLDSA65)
	hello.ServerName = "elsewhere.example"
	if c, _ := m.GetCertificate(hello); c.Leaf.Subject.CommonName != "web" {
		t.Errorf("another name: %v", c.Leaf.Subject)
	}
	// The root is not sent, the cross certificate is.
	m.mu.RLock()
	if n := len(m.classic.cert.Certificate); n != 1 {
		t.Errorf("%d certificates sent with the classic one", n)
	}
	if l := m.pqc.cert.Certificate; len(l) != 2 || string(l[1]) != string(w.cross.crt.Raw) {
		t.Errorf("%d certificates sent with the ML-DSA one", len(l))
	}
	m.mu.RUnlock()

	curl, err := exec.LookPath("curl")
	if err != nil {
		return
	}
	out, err := exec.Command(curl, "--noproxy", "localhost", "-sS", "--cacert", g.TLSCA, "https://"+addr+"/").CombinedOutput()
	if err != nil || string(out) != "hello" {
		t.Errorf("curl: %v %s", err, out)
	}
}

// TestIntermediate: with a CA below the root on both sides, whose
// certificates come in any order.
func TestIntermediate(t *testing.T) {
	w := newWorld(t)
	sub := issue(t, "Classic Sub CA", ecKey(t), w.root, nil)
	pqSub := issue(t, "PQ Sub CA", pqKey(t), w.pqRoot, nil)
	web, pq := issue(t, "web", ecKey(t), sub, nil), issue(t, "web pq", pqKey(t), pqSub, nil)
	cross := issue(t, "PQ CA", w.pqRoot.key, sub, nil) // the classic sub CA signs it
	m, err := New(t.TempDir(), config.General{
		TLSCert: w.p12("web.p12", "secret", web, w.root, sub), TLSCertPW: "secret",
		TLSPQCCert: w.p12("pq.p12", "secret", pq), TLSPQCCertPW: "secret", TLSPQCCA: w.certs("pqca.pem", cross, w.pqRoot, pqSub)})
	if err != nil {
		t.Fatal(err)
	}
	addr := serve(t, m)
	for want, trusted := range map[string]*entity{"classic": w.root, "ML-DSA": w.pqRoot} {
		if got, err := get(addr, "localhost", tls.VersionTLS13, trusted); err != nil || got != "web pq" {
			t.Errorf("trusts the %s root: %q %v", want, got, err)
		}
	}
	if got, err := get(addr, "localhost", tls.VersionTLS12, w.root); err != nil || got != "web" {
		t.Errorf("TLS 1.2: %q %v", got, err)
	}
}

// TestReload: changed files are used without a restart, and broken ones are
// not.
func TestReload(t *testing.T) {
	w := newWorld(t)
	g := w.general()
	m, err := New(t.TempDir(), g)
	if err != nil {
		t.Fatal(err)
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() { m.watch(stop, 5*time.Millisecond); close(done) }()
	defer func() { close(stop); <-done }()
	time.Sleep(20 * time.Millisecond)
	names := func() (string, string) {
		m.mu.RLock()
		defer m.mu.RUnlock()
		if m.pqc == nil {
			return m.classic.cert.Leaf.Subject.CommonName, ""
		}
		return m.classic.cert.Leaf.Subject.CommonName, m.pqc.cert.Leaf.Subject.CommonName
	}
	wait := func(what, classic, pqc string) {
		t.Helper()
		for range 400 {
			if a, b := names(); a == classic && b == pqc {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		a, b := names()
		t.Fatalf("%s: %q %q", what, a, b)
	}
	next := issue(t, "web next", w.web.key, w.root, nil)
	w.certs("web.pem", next)
	wait("replaced", "web next", "web pq")
	w.certs("pqca.pem", w.pqRoot)
	wait("no cross certificate", "web next", "")
	w.certs("pqca.pem", w.pqRoot, w.cross)
	wait("and back", "web next", "web pq")
	w.write("web.pem", []byte("nonsense"))
	time.Sleep(50 * time.Millisecond)
	wait("broken", "web next", "web pq")
}

// TestExpiresInUse: an ML-DSA certificate is not offered once it, or the
// cross certificate, has expired.
func TestExpiresInUse(t *testing.T) {
	w := newWorld(t)
	soon := time.Now().Add(1500 * time.Millisecond)
	g := w.general()
	w.certs("pqca.pem", w.pqRoot, issue(t, "PQ CA", w.pqRoot.key, w.root, func(c *x509.Certificate) { c.NotAfter = soon }))
	m, err := New(t.TempDir(), g)
	if err != nil {
		t.Fatal(err)
	}
	if m.pqc == nil || m.pqc.until.After(soon) {
		t.Fatalf("%+v", m.pqc)
	}
	addr := serve(t, m)
	time.Sleep(time.Until(soon) + 10*time.Millisecond)
	if got, err := get(addr, "localhost", tls.VersionTLS13, w.root); err != nil || got != "web" {
		t.Errorf("%q %v", got, err)
	}
}

func TestNewFails(t *testing.T) {
	if _, err := New(t.TempDir(), config.General{TLSCert: "/nowhere", TLSKey: "/nowhere"}); err == nil {
		t.Error("a missing certificate was replaced")
	}
	// Expired ones are served as before.
	w := newWorld(t)
	old := issue(t, "old", ecKey(t), w.root, func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) })
	m, err := New(t.TempDir(), config.General{TLSCert: w.certs("old.pem", old), TLSKey: w.key("old.key", old, "")})
	if err != nil || m.Leaf().Subject.CommonName != "old" {
		t.Errorf("expired: %v", err)
	}
}
