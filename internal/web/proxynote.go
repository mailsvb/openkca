package web

import (
	"net/http"
	"net/netip"
	"strings"
	"sync"

	"github.com/mailsvb/openkca/internal/acmeserver"
	"github.com/mailsvb/openkca/internal/estserver"
)

// Why a request that came through a proxy counts as unencrypted.
const (
	proxyUntrusted = "untrusted" // the proxy is not in trusted_proxies
	proxyScheme    = "scheme"    // it is, but does not say that the client used HTTPS
)

// maxProxyWarnings limits the addresses warned about: anyone can send
// forwarding headers.
const maxProxyWarnings = 50

// proxyWarnings remembers which proxies the log has a warning about.
type proxyWarnings struct {
	mu   sync.Mutex
	seen map[string]bool
}

func (p *proxyWarnings) first(key string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.seen[key] || len(p.seen) >= maxProxyWarnings {
		return false
	}
	if p.seen == nil {
		p.seen = map[string]bool{}
	}
	p.seen[key] = true
	return true
}

// proxyProblem tells why a request that a proxy passed on counts as
// unencrypted, and the proxy's address. The reason is "" for encrypted
// requests and for those without forwarding headers.
func (s *Server) proxyProblem(r *http.Request) (reason, proxy string) {
	if isSecure(r) || r.Header.Get("X-Forwarded-Proto") == "" && r.Header.Get("X-Forwarded-For") == "" {
		return "", ""
	}
	proxy = remoteIP(r)
	if a, err := netip.ParseAddr(proxy); err == nil {
		proxy = a.Unmap().String()
	}
	if s.trusted(proxy) {
		return proxyScheme, proxy
	}
	return proxyUntrusted, proxy
}

// warnProxy logs, once per proxy, that connectors refuse the requests it
// passes on.
func (s *Server) warnProxy(r *http.Request) {
	if !strings.HasPrefix(r.URL.Path, acmeserver.PathPrefix) && !strings.HasPrefix(r.URL.Path, estserver.PathPrefix) {
		return
	}
	reason, proxy := s.proxyProblem(r)
	if reason == "" || !s.proxyWarn.first(reason+" "+proxy) {
		return
	}
	switch reason {
	case proxyUntrusted:
		s.log.Warn("connector request refused: it counts as unencrypted, because the proxy it came from is not in general.trusted_proxies; if this is your TLS proxy, add its address", "proxy", proxy)
	case proxyScheme:
		s.log.Warn("connector request refused: the trusted proxy did not pass on X-Forwarded-Proto: https", "proxy", proxy, "x_forwarded_proto", r.Header.Get("X-Forwarded-Proto"))
	}
}
