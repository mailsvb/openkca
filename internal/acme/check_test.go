package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"

	client "golang.org/x/crypto/acme"

	"github.com/mailsvb/openkca/internal/acme/acmetest"
	"github.com/mailsvb/openkca/internal/db"
)

const (
	tok   = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA"
	thumb = "9jg46WB3rR_AHD-EBXdN7cBkH1WOu0tA3M9fm21mqTI"
)

func dnsName(v string) db.ACMEName { return db.ACMEName{Type: "dns", Value: v} }

// want checks the ACME error type of a failed check, "" for success.
func want(t *testing.T, what, typ string, steps []string, err error) {
	t.Helper()
	var e *CheckError
	switch {
	case typ == "" && err != nil, typ != "" && (!errors.As(err, &e) || e.Type != typ):
		t.Errorf("%s: %v, want %q; steps:\n%s", what, err, typ, strings.Join(steps, "\n"))
	case len(steps) == 0:
		t.Errorf("%s: no steps recorded", what)
	}
}

func fixture(t *testing.T) (*Checker, *acmetest.DNS, *acmetest.Hosts) {
	t.Helper()
	d, h := acmetest.NewDNS(t), &acmetest.Hosts{}
	return &Checker{Servers: []netip.AddrPort{netip.MustParseAddrPort(d.Addr)}, Dial: h.Dial}, d, h
}

func TestCheckDNS(t *testing.T) {
	ctx := context.Background()
	k, d, _ := fixture(t)
	d.TXT("_acme-challenge.a.internal", "something else")
	d.TXT("_acme-challenge.a.internal", DNSValue(tok, thumb))
	d.TXT("_acme-challenge.b.internal", "something else")
	d.CNAME("_acme-challenge.c.internal", "c.validation.internal")
	d.TXT("c.validation.internal", DNSValue(tok, thumb))
	for name, typ := range map[string]string{"a.internal": "", "b.internal": "unauthorized", "c.internal": "", "d.internal": "dns"} {
		steps, err := k.Check(ctx, DNS01, dnsName(name), tok, thumb)
		want(t, name, typ, steps, err)
	}

	// The first server does not know the name, the second does.
	empty := acmetest.NewDNS(t)
	k.Servers = slices.Insert(k.Servers, 0, netip.MustParseAddrPort(empty.Addr))
	steps, err := k.Check(ctx, DNS01, dnsName("a.internal"), tok, thumb)
	want(t, "second server", "", steps, err)
	if len(steps) != 2 || !strings.Contains(steps[0], empty.Addr) || !strings.Contains(steps[1], d.Addr) {
		t.Errorf("steps: %q", steps)
	}
	if q := empty.Queries(); len(q) == 0 || q[0] != "_acme-challenge.a.internal" {
		t.Errorf("the first server was asked for %q", q)
	}

	// No server at all is something else than no record.
	l, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	k.Servers = []netip.AddrPort{netip.MustParseAddrPort(l.LocalAddr().String())}
	l.Close()
	for _, typ := range []string{DNS01, HTTP01} {
		steps, err := k.Check(ctx, typ, dnsName("a.internal"), tok, thumb)
		want(t, "no server", "dns", steps, err)
		if err == nil || !strings.Contains(err.Error(), "no DNS server answered") {
			t.Errorf("%s without a server: %v", typ, err)
		}
	}
}

func TestCheckHTTP(t *testing.T) {
	ctx := context.Background()
	k, d, h := fixture(t)
	const path = "/.well-known/acme-challenge/"
	serve := func(fn http.HandlerFunc) string {
		s := httptest.NewServer(fn)
		t.Cleanup(s.Close)
		return s.Listener.Addr().String()
	}
	secret := "internal page: do not show"
	h.Set("10.0.0.1:80", serve(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "good.internal" && r.Host != "10.0.0.1" || r.URL.Path != path+tok {
			t.Errorf("request for %s%s", r.Host, r.URL)
		}
		w.Write([]byte(KeyAuthorization(tok, thumb) + "\n"))
	}))
	h.Set("10.0.0.2:80", serve(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(secret)) }))
	h.Set("10.0.0.3:80", serve(func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) }))
	redirect := func(to string) string {
		return serve(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, to, http.StatusFound) })
	}
	h.Set("10.0.0.4:80", redirect("http://good.internal"+path+tok))
	h.Set("10.0.0.5:80", redirect("http://good.internal:8080/"))
	h.Set("10.0.0.6:80", redirect("http://127.0.0.1/admin"))
	h.Set("10.0.0.7:80", redirect("http://loop.internal/"))
	h.Set("10.0.0.8:80", redirect("file:///etc/passwd"))
	tlsHost := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(KeyAuthorization(tok, thumb)))
	}))
	t.Cleanup(tlsHost.Close)
	h.Set("10.0.0.9:80", redirect("https://tls.internal"+path+tok))
	h.Set("10.0.0.9:443", tlsHost.Listener.Addr().String())
	h.Set("[fd00::1]:80", answering(t, KeyAuthorization(tok, thumb)))
	for name, addrs := range map[string][]string{"good.internal": {"10.0.0.1"}, "wrong.internal": {"10.0.0.2"}, "missing.internal": {"10.0.0.3"},
		"redirect.internal": {"10.0.0.4"}, "port.internal": {"10.0.0.5"}, "inside.internal": {"10.0.0.6"}, "loop.internal": {"10.0.0.7"},
		"file.internal": {"10.0.0.8"}, "tls.internal": {"10.0.0.9"}, "down.internal": {"10.0.0.99"}, "local.internal": {"127.0.0.1"},
		"meta.internal": {"169.254.169.254"}, "mapped.internal": {"::ffff:127.0.0.1"}, "six.internal": {"fd00::1"},
		"mixed.internal": {"127.0.0.1", "10.0.0.99", "fd00::1"}} {
		for _, a := range addrs {
			d.Address(name, a)
		}
	}
	for name, typ := range map[string]string{"good.internal": "", "wrong.internal": "unauthorized", "missing.internal": "unauthorized",
		"redirect.internal": "", "port.internal": "connection", "inside.internal": "connection", "loop.internal": "connection",
		"file.internal": "connection", "tls.internal": "", "down.internal": "connection", "local.internal": "connection",
		"meta.internal": "connection", "mapped.internal": "connection", "six.internal": "", "mixed.internal": "", "nobody.internal": "dns"} {
		steps, err := k.Check(ctx, HTTP01, dnsName(name), tok, thumb)
		want(t, name, typ, steps, err)
		if err != nil && strings.Contains(err.Error()+strings.Join(steps, ""), secret) {
			t.Errorf("%s: the answer is quoted: %v %q", name, err, steps)
		}
	}
	steps, err := k.Check(ctx, HTTP01, db.ACMEName{Type: "ip", Value: "10.0.0.1"}, tok, thumb)
	want(t, "IPv4 address", "", steps, err)
	steps, err = k.Check(ctx, HTTP01, db.ACMEName{Type: "ip", Value: "fd00::1"}, tok, thumb)
	want(t, "IPv6 address", "", steps, err)
	for _, a := range h.Dialed() {
		if ip := netip.MustParseAddrPort(a).Addr(); !ip.IsPrivate() {
			t.Errorf("connected to %s", a)
		}
	}

	// Only the networks listed, which may include special ones.
	k.Networks = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	steps, err = k.Check(ctx, HTTP01, dnsName("good.internal"), tok, thumb)
	want(t, "outside the networks", "connection", steps, err)
	h.Set("127.0.0.1:80", answering(t, KeyAuthorization(tok, thumb)))
	steps, err = k.Check(ctx, HTTP01, dnsName("local.internal"), tok, thumb)
	want(t, "loopback listed", "", steps, err)
}

func answering(t *testing.T, body string) string {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(body)) }))
	t.Cleanup(s.Close)
	return s.Listener.Addr().String()
}

func TestCheckTLSALPN(t *testing.T) {
	ctx := context.Background()
	k, d, h := fixture(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := &client.Client{Key: key}
	jwk, err := ParseJWK([]byte(jwkOf(t, key)))
	if err != nil {
		t.Fatal(err)
	}
	serve := func(addr, sni string, crt tls.Certificate, protos ...string) {
		l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{NextProtos: protos, GetCertificate: func(i *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if i.ServerName != sni {
				t.Errorf("%s: SNI %q, want %q", addr, i.ServerName, sni)
			}
			return &crt, nil
		}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() { c.(*tls.Conn).Handshake(); c.Close() }()
			}
		}()
		h.Set(addr, l.Addr().String())
	}
	cert := func(name string) tls.Certificate {
		t.Helper()
		crt, err := c.TLSALPN01ChallengeCert(tok, name)
		if err != nil {
			t.Fatal(err)
		}
		return crt
	}
	plain := httptest.NewUnstartedServer(nil)
	plain.StartTLS()
	t.Cleanup(plain.Close)
	const proto = "acme-tls/1"
	serve("10.0.0.1:443", "good.internal", cert("good.internal"), proto)
	serve("10.0.0.2:443", "other.internal", cert("good.internal"), proto)
	serve("10.0.0.3:443", "noproto.internal", cert("noproto.internal"))
	serve("10.0.0.4:443", "plain.internal", plain.TLS.Certificates[0], proto)
	serve("10.0.0.5:443", "5.0.0.10.in-addr.arpa", ipCert(t, c, "10.0.0.5"), proto)
	for name, addr := range map[string]string{"good.internal": "10.0.0.1", "other.internal": "10.0.0.2", "noproto.internal": "10.0.0.3",
		"plain.internal": "10.0.0.4", "down.internal": "10.0.0.99"} {
		d.Address(name, addr)
	}
	for name, typ := range map[string]string{"good.internal": "", "other.internal": "unauthorized", "noproto.internal": "unauthorized",
		"plain.internal": "unauthorized", "down.internal": "connection"} {
		steps, err := k.Check(ctx, TLSALPN01, dnsName(name), tok, jwk.Thumbprint)
		want(t, name, typ, steps, err)
	}
	steps, err := k.Check(ctx, TLSALPN01, dnsName("good.internal"), "anothertoken", jwk.Thumbprint)
	want(t, "another token", "unauthorized", steps, err)
	steps, err = k.Check(ctx, TLSALPN01, db.ACMEName{Type: "ip", Value: "10.0.0.5"}, tok, jwk.Thumbprint)
	want(t, "IP address", "", steps, err)
}

// ipCert is the challenge certificate for an address, which the client
// library makes for host names only: its extension on another template.
func ipCert(t *testing.T, c *client.Client, ip string) tls.Certificate {
	t.Helper()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), IPAddresses: []net.IP{net.ParseIP(ip)}}
	crt, err := c.TLSALPN01ChallengeCert(tok, "x.internal")
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(crt.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range leaf.Extensions {
		if e.Id.String() == "1.3.6.1.5.5.7.1.31" {
			tpl.ExtraExtensions = append(tpl.ExtraExtensions, e)
		}
	}
	key := crt.PrivateKey.(*ecdsa.PrivateKey)
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestReverseName(t *testing.T) {
	for in, want := range map[string]string{"192.0.2.1": "1.2.0.192.in-addr.arpa",
		"2001:db8::1": "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"} {
		if got := reverseName(netip.MustParseAddr(in)); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}
