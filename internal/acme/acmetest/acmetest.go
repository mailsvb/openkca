// Package acmetest helps to test the checks of ACME challenges: a DNS
// server and hosts that exist only inside the test.
package acmetest

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
)

// DNS is a DNS server on the loopback interface. Names it does not have do
// not exist.
type DNS struct {
	Addr string // "127.0.0.1:<port>"

	mu      sync.Mutex
	records map[string][]record // by lower-case name without a dot at the end
	fail    map[string]bool     // names that make the server fail
	closed  bool                // the server looks up no names for others
	queries []string
}

type record struct {
	typ  uint16
	data []byte
}

const (
	typeA     = 1
	typeCNAME = 5
	typeTXT   = 16
	typeAAAA  = 28
	typeCAA   = 257
)

// NewDNS starts a server that ends with the test.
func NewDNS(t testing.TB) *DNS {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	s := &DNS{Addr: c.LocalAddr().String(), records: map[string][]record{}}
	go func() {
		b := make([]byte, 4096)
		for {
			n, from, err := c.ReadFrom(b)
			if err != nil {
				return
			}
			if a := s.answer(b[:n]); a != nil {
				c.WriteTo(a, from)
			}
		}
	}()
	return s
}

func (s *DNS) add(name string, r record) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name = strings.ToLower(name)
	s.records[name] = append(s.records[name], r)
}

// Address adds an A or AAAA record.
func (s *DNS) Address(name, addr string) {
	a := netip.MustParseAddr(addr)
	typ := uint16(typeA)
	if a.Is6() {
		typ = typeAAAA
	}
	s.add(name, record{typ, a.AsSlice()})
}

// TXT adds a TXT record of up to 255 bytes.
func (s *DNS) TXT(name, value string) {
	s.add(name, record{typeTXT, append([]byte{byte(len(value))}, value...)})
}

// CAA adds a CAA record.
func (s *DNS) CAA(name string, flags byte, tag, value string) {
	s.add(name, record{typeCAA, append(append([]byte{flags, byte(len(tag))}, tag...), value...)})
}

// Remove deletes a name's records.
func (s *DNS) Remove(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.records, strings.ToLower(name))
}

// Fail makes the server answer SERVFAIL for a name.
func (s *DNS) Fail(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail == nil {
		s.fail = map[string]bool{}
	}
	s.fail[name] = true
}

// Close makes the server one that looks up no names for others: it answers
// without any of the flags that say that the answer is complete.
func (s *DNS) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
}

// CNAME makes name an alias.
func (s *DNS) CNAME(name, target string) { s.add(name, record{typeCNAME, encodeName(target)}) }

// Queries lists the names asked for.
func (s *DNS) Queries() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.queries...)
}

func encodeName(n string) []byte {
	var b []byte
	for _, l := range strings.Split(n, ".") {
		b = append(append(b, byte(len(l))), l...)
	}
	return append(b, 0)
}

func (s *DNS) answer(q []byte) []byte {
	if len(q) < 17 {
		return nil
	}
	var labels []string
	i := 12
	for i < len(q) && q[i] != 0 {
		end := i + 1 + int(q[i])
		if end > len(q) {
			return nil
		}
		labels = append(labels, string(q[i+1:end]))
		i = end
	}
	if i+5 > len(q) {
		return nil
	}
	typ := binary.BigEndian.Uint16(q[i+1:])
	question := q[12 : i+5]
	name := strings.ToLower(strings.Join(labels, "."))
	s.mu.Lock()
	defer s.mu.Unlock()
	s.queries = append(s.queries, name)
	var answers []byte
	count, exists := uint16(0), false
	for range 5 { // follow aliases, as a recursive server does
		alias := ""
		for _, r := range s.records[name] {
			exists = true
			if r.typ != typ && r.typ != typeCNAME {
				continue
			}
			answers = append(answers, encodeName(name)...)
			answers = binary.BigEndian.AppendUint16(answers, r.typ)
			answers = append(answers, 0, 1, 0, 0, 0, 1) // class IN, TTL 1
			answers = binary.BigEndian.AppendUint16(answers, uint16(len(r.data)))
			answers = append(answers, r.data...)
			count++
			if r.typ == typeCNAME && typ != typeCNAME {
				alias = decodeName(r.data)
			}
		}
		if alias == "" {
			break
		}
		name = alias
	}
	flags := uint16(0x8180) // a recursive answer
	switch {
	case s.closed:
		flags = 0x8100
	case s.fail[strings.ToLower(strings.Join(labels, "."))]:
		flags |= 2 // SERVFAIL
	case !exists:
		flags |= 3 // NXDOMAIN
	}
	out := append([]byte(nil), q[:2]...)
	out = binary.BigEndian.AppendUint16(out, flags)
	out = append(out, 0, 1)
	out = binary.BigEndian.AppendUint16(out, count)
	out = append(out, 0, 0, 0, 0)
	return append(append(out, question...), answers...)
}

func decodeName(b []byte) string {
	var l []string
	for len(b) > 0 && b[0] != 0 {
		l = append(l, string(b[1:1+b[0]]))
		b = b[1+b[0]:]
	}
	return strings.Join(l, ".")
}

// Hosts connects addresses ("10.0.0.5:80") to servers of the test.
type Hosts struct {
	mu     sync.Mutex
	to     map[string]string
	dialed []string
}

// Set has connections to addr end at the listener's address to.
func (h *Hosts) Set(addr, to string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.to == nil {
		h.to = map[string]string{}
	}
	h.to[addr] = to
}

// Dialed lists the addresses connections were made to.
func (h *Hosts) Dialed() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.dialed...)
}

// Dial is an acme.Checker's Dial function.
func (h *Hosts) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	h.mu.Lock()
	h.dialed = append(h.dialed, addr)
	to := h.to[addr]
	h.mu.Unlock()
	if to == "" {
		return nil, errors.New("connection refused")
	}
	var d net.Dialer
	return d.DialContext(ctx, network, to)
}
