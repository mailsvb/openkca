package acme

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/mailsvb/openkca/internal/acme/acmetest"
	"github.com/mailsvb/openkca/internal/db"
)

func TestCheckCAA(t *testing.T) {
	const account = "https://ca.example/acme/web/acct/1"
	k, d, _ := fixture(t)
	rr := func(name string, l ...string) {
		for _, r := range l {
			tag, value, _ := strings.Cut(r, " ")
			flags := byte(0)
			if s, ok := strings.CutPrefix(tag, "!"); ok {
				tag, flags = s, 0x80
			}
			d.CAA(name, flags, tag, value)
		}
	}
	rr("ours.example", "issue ca.example")
	rr("other.example", "issue letsencrypt.org", "iodef mailto:a@other.example")
	rr("both.example", "issue letsencrypt.org", "issue CA.Example")
	rr("second.example", "issue old-ca.example")
	rr("nobody.example", "issue ;")
	rr("wild.example", "issue ca.example", "issuewild ;")
	rr("wildonly.example", "issuewild ca.example")
	rr("iodef.example", "iodef mailto:a@iodef.example")
	rr("critical.example", "issue ca.example", "!future x")
	rr("notcritical.example", "issue ca.example", "future x", "!issuemail ;")
	rr("upper.example", "ISSUE other.example")
	rr("account.example", "issue ca.example; accounturi="+account)
	rr("stranger.example", "issue ca.example; accounturi="+account+"2")
	rr("twice.example", "issue ca.example; accounturi="+account+"; accounturi="+account)
	rr("dns.example", "issue ca.example; validationmethods=http-01,dns-01")
	rr("http.example", "issue ca.example;validationmethods=http-01")
	rr("unknownparam.example", "issue ca.example; foo=bar")
	rr("malformed.example", "issue ca.example; foo bar")
	d.CNAME("alias.example", "other.example")
	d.CNAME("www.ours.example", "other.example")
	d.Address("none.example", "10.0.0.1")
	d.Fail("broken.example")
	d.Address("host.broken.example", "10.0.0.1")
	for name, want := range map[string]string{
		"ours.example": "", "a.b.ours.example": "", "*.ours.example": "", "none.example": "", "missing.example": "", "nas.lan": "",
		"both.example": "", "second.example": "", "iodef.example": "", "account.example": "", "dns.example": "", "unknownparam.example": "",
		"notcritical.example": "", "wild.example": "", "wildonly.example": "", "*.wildonly.example": "",
		"other.example": "caa they name other CAs", "x.other.example": "caa they name other CAs", "nobody.example": "caa they name",
		"upper.example": "caa they name", "*.wild.example": "caa they name", "critical.example": `caa the property "future"`,
		"stranger.example": "caa accounturi", "twice.example": "caa a parameter", "http.example": "caa validationmethods does not list dns-01",
		"malformed.example": "caa they name", "alias.example": "caa they name", "www.ours.example": "caa they name",
		"broken.example": "dns ", "host.broken.example": "dns ",
	} {
		steps, err := k.CheckCAA(t.Context(), []CAAName{{dnsName(name), DNS01}}, []string{"ca.example", "old-ca.example"}, account)
		got := ""
		if err != nil {
			got = err.(*CheckError).Type + " " + err.Error()
		}
		typ, why, _ := strings.Cut(want, " ")
		if (got == "") != (want == "") || !strings.HasPrefix(got, typ) || !strings.Contains(got, why) || len(steps) != 1 || !strings.HasPrefix(steps[0], name+": ") {
			t.Errorf("%s: %q %q, want %q", name, got, steps, want)
		}
	}

	// All names of an order, each parent asked for once; addresses never.
	before := len(d.Queries())
	order := []CAAName{{db.ACMEName{Type: "ip", Value: "10.0.0.1"}, HTTP01}}
	for _, n := range []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"} {
		order = append(order, CAAName{dnsName(n + ".sub.ours.example"), db.ACMEManual})
	}
	if steps, err := k.CheckCAA(t.Context(), order, []string{"ca.example"}, account); err != nil || len(steps) != 10 {
		t.Errorf("%q %v", steps, err)
	}
	if n := len(d.Queries()) - before; n != 12 {
		t.Errorf("%d queries", n)
	}
	order = append(order, CAAName{dnsName("other.example"), DNS01})
	if _, err := k.CheckCAA(t.Context(), order, []string{"ca.example"}, account); err == nil {
		t.Error("one refused name of many was overlooked")
	}
	if steps, err := k.CheckCAA(t.Context(), order[:1], []string{"ca.example"}, account); err != nil || len(steps) != 0 {
		t.Errorf("addresses: %q %v", steps, err)
	}
}

// TestCAAServers: the first server that answers decides, and one that
// cannot know is not taken for "no records".
func TestCAAServers(t *testing.T) {
	inside, outside, closed := acmetest.NewDNS(t), acmetest.NewDNS(t), acmetest.NewDNS(t)
	inside.Address("nas.example", "10.0.0.1")
	outside.CAA("example", 0, "issue", "other.example")
	closed.Close()
	dead, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead.Close()
	check := func(servers ...string) error {
		k := &Checker{}
		for _, s := range servers {
			k.Servers = append(k.Servers, netip.MustParseAddrPort(s))
		}
		_, err := k.CheckCAA(t.Context(), []CAAName{{dnsName("nas.example"), DNS01}}, []string{"ca.example"}, "")
		return err
	}
	for name, tt := range map[string]struct {
		servers []string
		want    string
	}{
		"inside first":  {[]string{inside.Addr, outside.Addr}, ""},
		"outside first": {[]string{outside.Addr, inside.Addr}, "caa"},
		"closed first":  {[]string{closed.Addr, outside.Addr}, "caa"},
		"dead first":    {[]string{dead.LocalAddr().String(), outside.Addr}, "caa"},
		"only closed":   {[]string{closed.Addr}, "dns"},
		"only dead":     {[]string{dead.LocalAddr().String()}, "dns"},
	} {
		got := ""
		if err := check(tt.servers...); err != nil {
			got = err.(*CheckError).Type
		}
		if got != tt.want {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}
}

// TestCAATruncated: an answer too long for UDP comes over TCP.
func TestCAATruncated(t *testing.T) {
	u, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	l, err := net.Listen("tcp", u.LocalAddr().String())
	if err != nil {
		t.Skip(err)
	}
	defer l.Close()
	reply := func(q []byte, flags uint16, caa string) []byte {
		end := 12
		for q[end] != 0 {
			end += 1 + int(q[end])
		}
		end += 5
		b := append([]byte{}, q[:2]...)
		b = binary.BigEndian.AppendUint16(b, flags)
		b = append(b, 0, 1, 0, 0, 0, 0, 0, 0)
		b = append(b, q[12:end]...)
		if caa != "" {
			b[7] = 1
			b = append(b, 0xc0, 12, 1, 1, 0, 1, 0, 0, 0, 1)
			data := append([]byte{0, 5}, "issue"+caa...)
			b = append(binary.BigEndian.AppendUint16(b, uint16(len(data))), data...)
		}
		return b
	}
	go func() {
		b := make([]byte, 2048)
		for {
			n, from, err := u.ReadFrom(b)
			if err != nil {
				return
			}
			wrong := reply(b[:n], 0x8180, "ca.example")
			wrong[0]++ // of another question: to be ignored
			u.WriteTo(wrong, from)
			u.WriteTo(reply(b[:n], 0x8380, ""), from)
		}
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			var size [2]byte
			io.ReadFull(c, size[:])
			q := make([]byte, binary.BigEndian.Uint16(size[:]))
			io.ReadFull(c, q)
			a := reply(q, 0x8180, "long.example")
			c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(a))), a...))
			c.Close()
		}
	}()
	got, err := lookupCAA(context.Background(), netip.MustParseAddrPort(u.LocalAddr().String()), "nas.example")
	if err != nil || len(got) != 1 || got[0].value != "long.example" {
		t.Errorf("%+v %v", got, err)
	}
}

func TestSystemServers(t *testing.T) {
	l := systemServers()
	for i, a := range l {
		if !a.IsValid() || slices.Contains(l[:i], a) {
			t.Errorf("%v", l)
		}
	}
	t.Log(l)
}

func TestParseIssue(t *testing.T) {
	for in, want := range map[string]string{
		"ca.example": "ca.example[]", " ca.example ": "ca.example[]", "": "[]", ";": "[]", "ca.example;": "ca.example[]",
		"ca.example; a=b": "ca.example[{a b}]", "ca.example ;a = b;\tc=": "ca.example[{a b} {c }]",
		"ca example": "bad", "ca.example; a": "bad", "ca.example; a=b c": "bad", "ca.example; =b": "bad", "ca.example; a=b;": "bad", "-a.example": "bad",
	} {
		v, ok := parseIssue(in)
		got := "bad"
		if ok {
			got = v.issuer + "["
			for i, p := range v.params {
				if i > 0 {
					got += " "
				}
				got += "{" + p.tag + " " + p.value + "}"
			}
			got += "]"
		}
		if got != want {
			t.Errorf("%q: %s, want %s", in, got, want)
		}
	}
}
