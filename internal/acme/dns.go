package acme

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"

	"golang.org/x/net/dns/dnsmessage"
)

// typeCAA is the record type of RFC 8659, which the net package cannot look
// up.
const typeCAA dnsmessage.Type = 257

// errNoAnswer is a DNS server that answered but does not know: it failed,
// refused, or does not look up names it is not responsible for.
var errNoAnswer = errors.New("the server does not answer for this name")

// systemServers finds the DNS servers of the machine, which Go knows but
// does not tell: it dials them.
func systemServers() []netip.AddrPort {
	var mu sync.Mutex
	var l []netip.AddrPort
	r := &net.Resolver{PreferGo: true, Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
		mu.Lock()
		defer mu.Unlock()
		if a, err := netip.ParseAddrPort(addr); err == nil {
			l = append(l, a)
		}
		return nil, errNoAnswer
	}}
	// The name is not looked up: no connection is made.
	r.LookupTXT(context.Background(), "openkca.invalid.")
	mu.Lock()
	defer mu.Unlock()
	var out []netip.AddrPort
	seen := map[netip.AddrPort]bool{}
	for _, a := range l {
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out
}

// lookupCAA asks one DNS server for the CAA records of a name, following
// aliases. None without an error means that there are none.
func lookupCAA(ctx context.Context, server netip.AddrPort, name string) ([]caaRecord, error) {
	servers := []netip.AddrPort{server}
	if !server.IsValid() {
		servers = systemServers()
	}
	err := errNoAnswer
	for _, s := range servers {
		var l []caaRecord
		if l, err = exchangeCAA(ctx, s, name); err == nil || ctx.Err() != nil {
			return l, err
		}
	}
	return nil, err
}

func exchangeCAA(ctx context.Context, server netip.AddrPort, name string) ([]caaRecord, error) {
	n, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return nil, err
	}
	var id [2]byte
	rand.Read(id[:])
	q := dnsmessage.Question{Name: n, Type: typeCAA, Class: dnsmessage.ClassINET}
	head := dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true}
	b := dnsmessage.NewBuilder(nil, head)
	var opt dnsmessage.ResourceHeader
	if err := errors.Join(b.StartQuestions(), b.Question(q), b.StartAdditionals(), opt.SetEDNS0(1232, dnsmessage.RCodeSuccess, false),
		b.OPTResource(opt, dnsmessage.OPTResource{})); err != nil {
		return nil, err
	}
	msg, err := b.Finish()
	if err != nil {
		return nil, err
	}
	l, truncated, err := roundTrip(ctx, "udp", server, msg, head.ID, q)
	if truncated {
		l, _, err = roundTrip(ctx, "tcp", server, msg, head.ID, q)
	}
	return l, err
}

// roundTrip sends a question and reads the CAA records of the answer.
func roundTrip(ctx context.Context, network string, server netip.AddrPort, msg []byte, id uint16, q dnsmessage.Question) (l []caaRecord, truncated bool, err error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, network, server.String())
	if err != nil {
		return nil, false, err
	}
	defer c.Close()
	if t, ok := ctx.Deadline(); ok {
		c.SetDeadline(t)
	}
	defer context.AfterFunc(ctx, func() { c.Close() })()
	tcp := network == "tcp"
	if tcp {
		msg = append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...)
	}
	if _, err := c.Write(msg); err != nil {
		return nil, false, err
	}
	buf := make([]byte, 64<<10)
	for {
		var n int
		if tcp {
			if _, err := io.ReadFull(c, buf[:2]); err != nil {
				return nil, false, err
			}
			n = int(binary.BigEndian.Uint16(buf))
			_, err = io.ReadFull(c, buf[:n])
		} else {
			n, err = c.Read(buf)
		}
		if err != nil {
			return nil, false, err
		}
		l, truncated, ours, err := readCAA(buf[:n], id, q)
		if ours || tcp {
			return l, truncated && !tcp, err
		}
		// Not an answer to this question: somebody may be guessing.
	}
}

// readCAA reads an answer; ours is false for one to another question.
func readCAA(b []byte, id uint16, q dnsmessage.Question) (l []caaRecord, truncated, ours bool, err error) {
	var p dnsmessage.Parser
	h, err := p.Start(b)
	if err != nil || h.ID != id || !h.Response {
		return nil, false, false, errNoAnswer
	}
	got, err := p.Question()
	if err != nil || !strings.EqualFold(got.Name.String(), q.Name.String()) || got.Type != q.Type || got.Class != q.Class {
		return nil, false, false, errNoAnswer
	}
	if h.Truncated {
		return nil, true, true, errNoAnswer
	}
	if h.RCode != dnsmessage.RCodeSuccess && h.RCode != dnsmessage.RCodeNameError {
		return nil, false, true, fmt.Errorf("%w (%s)", errNoAnswer, strings.TrimPrefix(h.RCode.String(), "RCode"))
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, false, true, err
	}
	alias := false
	for {
		r, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, false, true, err
		}
		alias = alias || r.Type == dnsmessage.TypeCNAME
		if r.Type != typeCAA || r.Class != dnsmessage.ClassINET {
			if err := p.SkipAnswer(); err != nil {
				return nil, false, true, err
			}
			continue
		}
		u, err := p.UnknownResource()
		if err != nil {
			return nil, false, true, err
		}
		c, err := parseCAA(u.Data)
		if err != nil {
			return nil, false, true, err
		}
		l = append(l, c)
	}
	// "None" counts only from a server that has the whole answer: one that
	// is responsible for the name, or looks names up for others.
	if len(l) == 0 && !h.RecursionAvailable && (!h.Authoritative || alias) {
		return nil, false, true, errNoAnswer
	}
	return l, false, true, nil
}
