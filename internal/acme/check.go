package acme

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mailsvb/openkca/internal/db"
)

// Limits of a check.
const (
	checkTimeout  = 20 * time.Second // the whole check
	dnsTimeout    = 4 * time.Second  // one DNS server
	dialTimeout   = 5 * time.Second  // one address
	maxRedirects  = 10
	maxBody       = 1024
	maxAddresses  = 4
	maxStepLength = 300
)

// CheckError is why a challenge could not be proven.
type CheckError struct {
	Type   string // ACME error type without its prefix: "dns", "connection", "tls", "unauthorized"
	Detail string // for the client; never quotes what a server answered
}

func (e *CheckError) Error() string { return e.Detail }

func checkErr(typ, format string, a ...any) error { return &CheckError{typ, fmt.Sprintf(format, a...)} }

// Checker checks challenges. The clients choose which hosts it connects
// to, so it keeps to Networks and tells a client no more than that a check
// failed and at which stage.
type Checker struct {
	Servers  []netip.AddrPort // DNS servers in order; an invalid one is the machine's resolver
	Networks []netip.Prefix   // where it may connect to; empty: anywhere but special addresses

	// Dial replaces the connections to the hosts checked, in tests.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// NewChecker returns the checker for a valid connector configuration.
func NewChecker(c Config) *Checker {
	k := &Checker{}
	if c.SystemDNS {
		k.Servers = append(k.Servers, netip.AddrPort{})
	}
	for _, s := range c.DNS {
		if a, err := ParseDNSServer(s); err == nil {
			k.Servers = append(k.Servers, a)
		}
	}
	for _, n := range c.Networks {
		if p, err := netip.ParsePrefix(strings.TrimSpace(n)); err == nil {
			k.Networks = append(k.Networks, p.Masked())
		}
	}
	return k
}

// Check proves that the holder of the key with the given thumbprint
// controls name (a host name without "*." or an IP address) by the
// challenge typ with token. steps tells what was tried, for the
// administrator.
func (k *Checker) Check(ctx context.Context, typ string, name db.ACMEName, token, thumbprint string) (steps []string, err error) {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	r := &run{Checker: k}
	switch typ {
	case HTTP01:
		err = r.http(ctx, name.Value, KeyAuthorization(token, thumbprint))
	case DNS01:
		err = r.dns(ctx, name.Value, DNSValue(token, thumbprint))
	case TLSALPN01:
		err = r.tlsALPN(ctx, name, KeyAuthorization(token, thumbprint))
	default:
		err = checkErr("malformed", "unknown challenge type")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.steps), err
}

// run is one check. A connection attempt may outlive the check it was made
// for, so what it records is guarded.
type run struct {
	*Checker
	mu    sync.Mutex
	steps []string
	stop  error // why the HTTP client was stopped, where its own error hides it
}

func (r *run) halt(err error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stop = err
	return err
}

func (r *run) halted() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stop
}

func (r *run) step(format string, a ...any) {
	s := fmt.Sprintf(format, a...)
	if len(s) > maxStepLength {
		s = strings.ToValidUTF8(s[:maxStepLength], "") + "…"
	}
	r.mu.Lock()
	r.steps = append(r.steps, s)
	r.mu.Unlock()
}

// allowed reports whether the checks may connect to an address.
func (k *Checker) allowed(a netip.Addr) bool {
	a = a.Unmap()
	if a.Zone() != "" {
		return false
	}
	if len(k.Networks) > 0 {
		return slices.ContainsFunc(k.Networks, func(p netip.Prefix) bool { return p.Contains(a) })
	}
	return a.IsGlobalUnicast() // not unspecified, loopback, link-local, multicast or broadcast
}

func serverName(s netip.AddrPort) string {
	if !s.IsValid() {
		return "the system's DNS"
	}
	if s.Port() == 53 {
		return s.Addr().String()
	}
	return s.String()
}

// resolver asks one DNS server, or the machine's.
func resolver(s netip.AddrPort) *net.Resolver {
	if !s.IsValid() {
		return net.DefaultResolver
	}
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, s.String())
	}}
}

// notFound tells whether a DNS server answered that there is no such
// record.
func notFound(err error) bool {
	var e *net.DNSError
	return errors.As(err, &e) && e.IsNotFound
}

// dnsReason says in a few words why a lookup failed.
func dnsReason(err error) string {
	var e *net.DNSError
	switch {
	case errors.As(err, &e) && e.IsNotFound:
		return "no such record"
	case errors.As(err, &e) && e.IsTimeout, errors.Is(err, context.DeadlineExceeded):
		return "no answer in time"
	case errors.As(err, &e):
		return e.Err
	}
	return err.Error()
}

// ask queries the DNS servers in order until fn is satisfied.
func (r *run) ask(ctx context.Context, fn func(ctx context.Context, s netip.AddrPort, res *net.Resolver) bool) bool {
	for _, s := range r.Servers {
		if ctx.Err() != nil {
			return false
		}
		one, cancel := context.WithTimeout(ctx, dnsTimeout)
		ok := fn(one, s, resolver(s))
		cancel()
		if ok {
			return true
		}
	}
	return false
}

// dns checks dns-01: a TXT record at _acme-challenge.<name>. The servers
// follow CNAMEs. It is enough when one server knows the value.
func (r *run) dns(ctx context.Context, host, want string) error {
	name := "_acme-challenge." + host
	found, answered := false, false
	ok := r.ask(ctx, func(ctx context.Context, s netip.AddrPort, res *net.Resolver) bool {
		txt, err := res.LookupTXT(ctx, name+".")
		if err != nil {
			r.step("%s: TXT %s: %s", serverName(s), name, dnsReason(err))
			answered = answered || notFound(err)
			return false
		}
		found = true
		for _, t := range txt {
			if subtle.ConstantTimeCompare([]byte(t), []byte(want)) == 1 {
				r.step("%s: TXT %s has the right value", serverName(s), name)
				return true
			}
		}
		r.step("%s: TXT %s has %d other value(s), expected %s", serverName(s), name, len(txt), want)
		return false
	})
	switch {
	case ok:
		return nil
	case found:
		return checkErr("unauthorized", "the TXT record at %s does not have the expected value", name)
	case !answered:
		return checkErr("dns", "no DNS server answered for %s", name)
	}
	return checkErr("dns", "there is no TXT record at %s", name)
}

// addresses finds where to connect for a host: its addresses that are
// allowed.
func (r *run) addresses(ctx context.Context, host string) ([]netip.Addr, error) {
	var all []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		all = []netip.Addr{a}
	} else {
		answered := false
		r.ask(ctx, func(ctx context.Context, s netip.AddrPort, res *net.Resolver) bool {
			l, err := res.LookupNetIP(ctx, "ip", strings.TrimSuffix(host, ".")+".")
			if err != nil {
				r.step("%s: %s: %s", serverName(s), host, dnsReason(err))
				answered = answered || notFound(err)
				return false
			}
			all = l
			return len(l) > 0
		})
		if len(all) == 0 && !answered {
			return nil, checkErr("dns", "no DNS server answered for %s", host)
		}
		if len(all) == 0 {
			return nil, checkErr("dns", "the name %s has no address", host)
		}
	}
	var out []netip.Addr
	for _, a := range all {
		a = a.Unmap()
		switch {
		case slices.Contains(out, a):
		case !r.allowed(a):
			r.step("%s is %s: not in an allowed network", host, a)
		case len(out) < maxAddresses:
			r.step("%s is %s", host, a)
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return nil, checkErr("connection", "the address of %s is not in a network this server may connect to", host)
	}
	return out, nil
}

// connect opens a TCP connection to a host at one of its allowed
// addresses. What was looked up is what it connects to: the name is not
// resolved again.
func (r *run) connect(ctx context.Context, host, port string) (net.Conn, error) {
	l, err := r.addresses(ctx, host)
	if err != nil {
		return nil, err
	}
	dial := r.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	for _, a := range l {
		one, cancel := context.WithTimeout(ctx, dialTimeout)
		c, err := dial(one, "tcp", hostPort(a, port))
		cancel()
		if err == nil {
			return c, nil
		}
		r.step("%s: %v", hostPort(a, port), netReason(err))
	}
	return nil, checkErr("connection", "cannot connect to %s on port %s", host, port)
}

// netReason leaves the addresses out of a network error.
func netReason(err error) error {
	var op *net.OpError
	if errors.As(err, &op) {
		err = op.Err
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.New("no answer in time")
	}
	return err
}

// http checks http-01: the key authorization at a well-known path on port
// 80. Redirects may lead to ports 80 and 443 of any host in an allowed
// network; certificates do not matter on the way.
func (r *run) http(ctx context.Context, host, want string) error {
	token, _, _ := strings.Cut(want, ".")
	at := host
	if a, err := netip.ParseAddr(host); err == nil && a.Is6() {
		at = "[" + host + "]"
	}
	c := &http.Client{
		Transport: &http.Transport{
			DisableKeepAlives:      true,
			TLSClientConfig:        &tls.Config{InsecureSkipVerify: true},
			TLSHandshakeTimeout:    dialTimeout,
			ResponseHeaderTimeout:  dialTimeout,
			MaxResponseHeaderBytes: 32 << 10,
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				h, p, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				conn, err := r.connect(ctx, h, p)
				if err != nil {
					return nil, r.halt(err)
				}
				return conn, nil
			},
		},
		CheckRedirect: func(q *http.Request, via []*http.Request) error {
			r.step("redirected to %s", q.URL.Redacted())
			switch {
			case len(via) > maxRedirects:
				return r.halt(checkErr("connection", "%s redirects too often", host))
			case !webPort(q.URL):
				return r.halt(checkErr("connection", "%s redirects to an address other than http on port 80 or https on port 443", host))
			}
			return nil
		},
	}
	u := "http://" + at + "/.well-known/acme-challenge/" + token
	q, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return checkErr("malformed", "the name %s cannot be part of an address", host)
	}
	q.Header.Set("User-Agent", "OpenKCA ACME check")
	r.step("GET %s", u)
	res, err := c.Do(q)
	if err != nil {
		if stop := r.halted(); stop != nil {
			return stop
		}
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		r.step("%v", netReason(err))
		return checkErr("connection", "%s did not answer the request for the challenge", host)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		r.step("status %d", res.StatusCode)
		return checkErr("unauthorized", "%s answered the request for the challenge with status %d", host, res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, maxBody))
	if err != nil {
		r.step("%v", netReason(err))
		return checkErr("connection", "%s did not answer the request for the challenge completely", host)
	}
	if subtle.ConstantTimeCompare(bytes.TrimRight(b, " \t\r\n"), []byte(want)) != 1 {
		r.step("status 200, but not the expected content")
		return checkErr("unauthorized", "%s answered the request for the challenge with something else", host)
	}
	r.step("status 200 with the expected content")
	return nil
}

func webPort(u *url.URL) bool {
	p := u.Port()
	return u.Scheme == "http" && (p == "" || p == "80") || u.Scheme == "https" && (p == "" || p == "443")
}

// tlsALPN checks tls-alpn-01 (RFC 8737): a certificate on port 443 for the
// protocol "acme-tls/1", for exactly the name, with the hash of the key
// authorization in a critical extension.
func (r *run) tlsALPN(ctx context.Context, name db.ACMEName, keyAuth string) error {
	const proto = "acme-tls/1"
	host, sni := name.Value, name.Value
	var ip netip.Addr
	if name.Type == "ip" {
		var err error
		if ip, err = netip.ParseAddr(host); err != nil {
			return checkErr("malformed", "%q is not an IP address", host)
		}
		sni = reverseName(ip)
	}
	conn, err := r.connect(ctx, host, "443")
	if err != nil {
		return err
	}
	defer conn.Close()
	t := tls.Client(conn, &tls.Config{ServerName: sni, NextProtos: []string{proto}, MinVersion: tls.VersionTLS12, InsecureSkipVerify: true})
	if err := t.HandshakeContext(ctx); err != nil {
		r.step("TLS for %s: %v", sni, netReason(err))
		return checkErr("tls", "the TLS connection to %s for the protocol %s failed", host, proto)
	}
	st := t.ConnectionState()
	refuse := func(what string) error {
		r.step("TLS for %s: %s", sni, what)
		return checkErr("unauthorized", "%s did not answer with the certificate for the challenge: %s", host, what)
	}
	if st.NegotiatedProtocol != proto || len(st.PeerCertificates) == 0 {
		return refuse("the protocol " + proto + " was not chosen")
	}
	c := st.PeerCertificates[0]
	if name.Type == "ip" {
		if len(c.IPAddresses) != 1 || !c.IPAddresses[0].Equal(ip.AsSlice()) || len(c.DNSNames)+len(c.EmailAddresses)+len(c.URIs) > 0 {
			return refuse("the certificate is not for exactly this address")
		}
	} else if len(c.DNSNames) != 1 || !strings.EqualFold(c.DNSNames[0], host) || len(c.IPAddresses)+len(c.EmailAddresses)+len(c.URIs) > 0 {
		return refuse("the certificate is not for exactly this name")
	}
	if !hasKeyAuth(c, keyAuth) {
		return refuse("its acmeIdentifier extension is missing, not critical or has another value")
	}
	r.step("TLS for %s: the expected certificate", sni)
	return nil
}

func hasKeyAuth(c *x509.Certificate, keyAuth string) bool {
	want := sha256.Sum256([]byte(keyAuth))
	seen, ok := 0, false
	for _, e := range c.Extensions {
		if !e.Id.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 31}) {
			continue
		}
		seen++
		var got []byte
		rest, err := asn1.Unmarshal(e.Value, &got)
		ok = err == nil && len(rest) == 0 && e.Critical && subtle.ConstantTimeCompare(got, want[:]) == 1
	}
	return seen == 1 && ok
}

// reverseName is the name of an address in the reverse DNS zone, the SNI
// for it (RFC 8738, 6).
func reverseName(a netip.Addr) string {
	a = a.Unmap()
	b := a.AsSlice()
	slices.Reverse(b)
	var s strings.Builder
	for _, x := range b {
		if a.Is4() {
			fmt.Fprintf(&s, "%d.", x)
		} else {
			fmt.Fprintf(&s, "%x.%x.", x&15, x>>4)
		}
	}
	if a.Is4() {
		return s.String() + "in-addr.arpa"
	}
	return s.String() + "ip6.arpa"
}
