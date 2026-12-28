package audit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

var ctx = context.Background()

func newLog(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	for _, stmt := range DDL {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

func appendAll(t *testing.T, db *sql.DB, key []byte, actions ...string) {
	t.Helper()
	for _, a := range actions {
		e := Event{Action: a, Actor: "x"}
		if err := Append(ctx, db, &e, key); err != nil {
			t.Fatal(err)
		}
	}
}

// tamper changes the file as someone with write access could.
func tamper(t *testing.T, db *sql.DB, stmts ...string) {
	t.Helper()
	for _, s := range append([]string{"DROP TRIGGER IF EXISTS audit_no_update", "DROP TRIGGER IF EXISTS audit_no_delete"}, stmts...) {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
}

func verify(t *testing.T, db *sql.DB, key []byte, problem string, id int64) Report {
	t.Helper()
	r, err := Verify(ctx, db, key)
	if err != nil {
		t.Fatal(err)
	}
	if r.Problem != problem || r.ProblemID != id {
		t.Fatalf("verify: problem %q at %d, want %q at %d", r.Problem, r.ProblemID, problem, id)
	}
	return r
}

func TestVerify(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	fill := func(t *testing.T) *sql.DB {
		db := newLog(t)
		appendAll(t, db, nil, "database.create")
		appendAll(t, db, key, "audit.key", "database.unlock", "key.generate")
		appendAll(t, db, nil, "database.unlock_failed")
		appendAll(t, db, key, "database.unlock", "key.export")
		return db
	}
	r := verify(t, fill(t), key, "", 0)
	if r.Entries != 7 || r.Sealed != 5 || r.SealedFrom != 2 || r.SealedTo != 7 {
		t.Errorf("report %+v", r)
	}
	verify(t, fill(t), nil, "", 0)
	verify(t, newLog(t), key, "", 0)

	for _, c := range []struct {
		name    string
		stmts   []string
		problem string
		id      int64
	}{
		{"changed", []string{"UPDATE audit SET detail='x' WHERE id=4"}, ProblemHash, 4},
		{"outcome", []string{"UPDATE audit SET outcome='success', actor='y' WHERE id=5"}, ProblemHash, 5},
		{"moved text", []string{"UPDATE audit SET actor='', client='x' WHERE id=3"}, ProblemHash, 3},
		{"removed", []string{"DELETE FROM audit WHERE id=5"}, ProblemGap, 6},
		{"head", []string{"DELETE FROM audit WHERE id=1"}, ProblemGap, 2},
		{"tail", []string{"DELETE FROM audit WHERE id>5"}, ProblemTail, 6},
		{"seal", []string{"UPDATE audit SET mac=zeroblob(32) WHERE id=6"}, ProblemSeal, 6},
		{"seal removed", []string{"UPDATE audit SET mac=NULL WHERE id=6"}, ProblemUnsealed, 6},
	} {
		t.Run(c.name, func(t *testing.T) {
			db := fill(t)
			tamper(t, db, c.stmts...)
			verify(t, db, key, c.problem, c.id)
			// What is logged later does not hide it.
			appendAll(t, db, key, "database.unlock")
			if r, _ := Verify(ctx, db, key); r.OK() {
				t.Error("hidden by a new entry")
			}
		})
	}
}

// TestForgedChain rewrites the log with a correct chain, which anyone who
// can write the file can: only the seals show it.
func TestForgedChain(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	db := newLog(t)
	appendAll(t, db, key, "audit.key", "key.generate", "key.export")
	all, _ := List(ctx, db, Filter{})
	tamper(t, db, "DELETE FROM audit")
	var prev []byte
	for i := len(all) - 1; i >= 0; i-- {
		e := all[i]
		if e.Action == "key.export" {
			e.Action = "key.extract"
		}
		mac := e.MAC
		if err := e.insert(ctx, db, prev, nil); err != nil {
			t.Fatal(err)
		}
		db.Exec("UPDATE audit SET mac=? WHERE id=?", mac, e.ID)
		prev = e.Hash
	}
	verify(t, db, nil, "", 0)
	verify(t, db, key, ProblemSeal, 3)
	verify(t, db, bytes.Repeat([]byte{8}, 32), ProblemSeal, 1)
}

func TestReseal(t *testing.T) {
	old, key := bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{8}, 32)
	db := newLog(t)
	appendAll(t, db, old, "audit.key", "key.generate", "key.export")
	if err := Reseal(ctx, db, old, key); err != nil {
		t.Fatal(err)
	}
	verify(t, db, key, "", 0)
	if _, err := db.Exec("UPDATE audit SET detail='x'"); err == nil {
		t.Error("entries can be changed after resealing")
	}
	// A forged entry does not become genuine.
	tamper(t, db, "UPDATE audit SET mac=zeroblob(32) WHERE id=2")
	if _, err := db.Exec(noUpdateDDL); err != nil {
		t.Fatal(err)
	}
	if err := Reseal(ctx, db, key, old); err != nil {
		t.Fatal(err)
	}
	verify(t, db, old, ProblemSeal, 2)
}

func TestFilter(t *testing.T) {
	db := newLog(t)
	day := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for i, e := range []Event{
		{Action: "database.unlock", At: day, Actor: "password"},
		{Action: "database.options", At: day.Add(12*time.Hour + 5*time.Millisecond), Detail: "100%_x"},
		{Action: "server.login", At: day.AddDate(0, 0, 1), Client: "192.0.2.7"},
		{Action: "server.start", At: day.AddDate(0, 0, 1).Add(time.Hour), Outcome: Failure},
		{Action: "cert.issue", At: day.AddDate(0, 0, 2), ItemID: 4, Data: map[string]any{"serial": "ABCD", "n": 3}},
	} {
		if err := Append(ctx, db, &e, nil); err != nil {
			t.Fatal(i, err)
		}
	}
	for _, c := range []struct {
		f    Filter
		want string
	}{
		{Filter{}, "5 4 3 2 1"},
		{Filter{Limit: 2}, "5 4"},
		{Filter{Before: 3}, "2 1"},
		{Filter{Item: 4}, "5"},
		{Filter{From: day.AddDate(0, 0, 1)}, "5 4 3"},
		{Filter{To: day.AddDate(0, 0, 1)}, "2 1"},
		{Filter{Category: "access"}, "3 1"},
		{Filter{Category: "database"}, "2"},
		{Filter{Category: "server"}, "4"},
		{Filter{Category: "nonsense"}, ""},
		{Filter{Outcome: Failure}, "4"},
		{Filter{Text: "0%_"}, "2"},
		{Filter{Text: "%"}, "2"},
		{Filter{Text: "abcd"}, "5"},
		{Filter{Text: "192.0.2"}, "3"},
	} {
		es, err := List(ctx, db, c.f)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, e := range es {
			ids = append(ids, strconv.FormatInt(e.ID, 10))
			if c.f.Category != "" && e.Category() != c.f.Category {
				t.Errorf("%s has category %s", e.Action, e.Category())
			}
		}
		if got := strings.Join(ids, " "); got != c.want {
			t.Errorf("%+v: %q, want %q", c.f, got, c.want)
		}
	}
	es, _ := List(ctx, db, Filter{Item: 4})
	if p := es[0].Pairs(); len(p) != 2 || p[0] != (Pair{"n", "3"}) || p[1] != (Pair{"serial", "ABCD"}) {
		t.Errorf("pairs %v", p)
	}
}

func TestExport(t *testing.T) {
	db := newLog(t)
	for _, e := range []Event{
		{Action: "cert.issue", ItemID: 3, ItemName: "=1+1", Detail: "a,\"b\"\nc", Data: map[string]any{"serial": "01"}},
		{Action: "database.unlock"},
	} {
		if err := Append(ctx, db, &e, []byte("k")); err != nil {
			t.Fatal(err)
		}
	}
	out := func(format string) string {
		var b bytes.Buffer
		w, err := NewWriter(&b, format, "home")
		if err != nil {
			t.Fatal(err)
		}
		if err := Each(ctx, db, Filter{}, 0, w.Write); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	rows, err := csv.NewReader(strings.NewReader(out(CSV))).ReadAll()
	if err != nil || len(rows) != 3 || len(rows[1]) != len(rows[0]) {
		t.Fatalf("csv %v %v", rows, err)
	}
	if r := rows[1]; r[0] != "home" || r[1] != "1" || r[10] != "'=1+1" || r[11] != "a,\"b\"\nc" || r[12] != `{"serial":"01"}` {
		t.Errorf("csv row %q", r)
	}
	lines := strings.Split(strings.TrimSpace(out(JSONL)), "\n")
	var e struct {
		Log, Action, Hash, Seal string
		Item_name               string
		Data                    map[string]string
	}
	if len(lines) != 2 || json.Unmarshal([]byte(lines[0]), &e) != nil || e.Log != "home" || e.Item_name != "=1+1" ||
		e.Data["serial"] != "01" || len(e.Hash) != 64 || len(e.Seal) != 64 {
		t.Errorf("jsonl %q %+v", lines, e)
	}
	if _, err := NewWriter(io.Discard, "xml", ""); err == nil {
		t.Error("unknown format accepted")
	}
}

func TestServer(t *testing.T) {
	dir := t.TempDir()
	var sent []string
	s, err := OpenServer(ctx, dir, func(log string, e Event) { sent = append(sent, log+" "+e.Action+" "+e.Actor+" "+e.Client) })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Record(WithActor(WithClient(ctx, "192.0.2.1"), "password"), Event{Action: "server.login"}); err != nil {
		t.Fatal(err)
	}
	// A client that has gone does not keep its event out of the log.
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if id, err := s.Record(gone, Event{Action: "server.logout"}); err != nil || id != 2 {
		t.Fatal(id, err)
	}
	if got := strings.Join(sent, ";"); got != ServerLog+" server.login password 192.0.2.1;"+ServerLog+" server.logout system " {
		t.Errorf("sent %q", got)
	}
	s.Close()
	if fi, err := os.Stat(filepath.Join(dir, ServerFile)); err != nil || fi.Mode().Perm()&0o077 != 0 {
		t.Errorf("mode %v %v", fi.Mode(), err)
	}
	if s, err = OpenServer(ctx, dir, nil); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if r, err := s.Verify(ctx); err != nil || !r.OK() || r.Entries != 2 {
		t.Errorf("verify %+v %v", r, err)
	}
	var none *Server
	if _, err := none.Record(ctx, Event{Action: "x"}); err != nil {
		t.Error(err)
	}
}

func TestParseSyslog(t *testing.T) {
	for in, want := range map[string]string{
		"udp://syslog.lan": "udp syslog.lan:514", "tcp://192.0.2.1:1514/": "tcp 192.0.2.1:1514",
		"tls://[2001:db8::1]": "tls [2001:db8::1]:6514",
		"syslog.lan":          "", "http://x": "", "udp://": "", "udp://a/b": "", "tcp://u@h": "",
	} {
		n, a, err := ParseSyslog(in)
		if got := strings.TrimSpace(n + " " + a); got != want || (err == nil) != (want != "") {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
}

var syslogRE = regexp.MustCompile(`^<(\d+)>1 \d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z \S+ openkca \d+ (\S+) - (\{.*\})$`)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func event(id int64, action, outcome string) Event {
	return Event{ID: id, At: time.Now(), Action: action, Outcome: outcome, Hash: []byte{1}}
}

func TestSyslogUDP(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	s, err := NewSyslog("udp://"+pc.LocalAddr().String(), "", quiet())
	if err != nil {
		t.Fatal(err)
	}
	s.Send("home", event(1, "key.export", Success))
	s.Send("home", event(2, "server.login_failed", Failure))
	b := make([]byte, 4096)
	for i, want := range []string{"109 key.export", "108 server.login_failed"} {
		pc.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, _, err := pc.ReadFrom(b)
		if err != nil {
			t.Fatal(err)
		}
		m := syslogRE.FindSubmatch(b[:n])
		var r record
		if m == nil || string(m[1])+" "+string(m[2]) != want || json.Unmarshal(m[3], &r) != nil || r.ID != int64(i+1) || r.Log != "home" {
			t.Fatalf("message %q", b[:n])
		}
	}
	s.Close(ctx)
}

func readFrame(r *bufio.Reader) (string, error) {
	n, err := r.ReadString(' ')
	if err != nil {
		return "", err
	}
	l, err := strconv.Atoi(strings.TrimSpace(n))
	if err != nil {
		return "", err
	}
	b := make([]byte, l)
	_, err = io.ReadFull(r, b)
	return string(b), err
}

// TestSyslogReconnect stops the server between two events: the second one
// arrives once it is back.
func TestSyslogReconnect(t *testing.T) {
	old := syslogRetry
	syslogRetry = 10 * time.Millisecond
	defer func() { syslogRetry = old }()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	s, err := NewSyslog("tcp://"+addr, "", quiet())
	if err != nil {
		t.Fatal(err)
	}
	receive := func(l net.Listener, action string) net.Conn {
		t.Helper()
		c, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		m, err := readFrame(bufio.NewReader(c))
		if err != nil || !syslogRE.MatchString(m) || !strings.Contains(m, action) {
			t.Fatalf("message %q %v", m, err)
		}
		return c
	}
	s.Send("home", event(1, "key.generate", Success))
	c := receive(l, "key.generate")
	c.Close()
	l.Close()
	time.Sleep(50 * time.Millisecond)
	s.Send("home", event(2, "key.export", Success))
	time.Sleep(50 * time.Millisecond)
	if l, err = net.Listen("tcp", addr); err != nil {
		t.Skip("the port was taken meanwhile")
	}
	defer l.Close()
	receive(l, "key.export").Close()
	s.Close(ctx)
}

func TestSyslogTLS(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "syslog"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got := make(chan string, 1)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			if m, err := readFrame(bufio.NewReader(c)); err == nil {
				got <- m
			}
			c.Close()
		}
	}()
	// The system does not trust the certificate: nothing is sent.
	s, err := NewSyslog("tls://"+l.Addr().String(), "", quiet())
	if err != nil {
		t.Fatal(err)
	}
	s.Send("home", event(1, "key.export", Success))
	short, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	s.Close(short)
	cancel()
	select {
	case m := <-got:
		t.Fatalf("sent to an untrusted server: %q", m)
	default:
	}
	if s, err = NewSyslog("tls://"+l.Addr().String(), ca, quiet()); err != nil {
		t.Fatal(err)
	}
	s.Send("home", event(1, "key.export", Success))
	select {
	case m := <-got:
		if !syslogRE.MatchString(m) {
			t.Errorf("message %q", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("nothing arrived")
	}
	s.Close(ctx)
	if _, err := NewSyslog("tls://x", filepath.Join(t.TempDir(), "none"), quiet()); err == nil {
		t.Error("missing CA file accepted")
	}
}

// TestSyslogFull: a server that cannot be reached never blocks the log.
func TestSyslogFull(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	s, err := NewSyslog("tcp://"+addr, "", quiet())
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		for i := range syslogQueue + 100 {
			s.Send("home", event(int64(i), "key.generate", Success))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Send blocks")
	}
	short, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	s.Close(short)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dropped < 90 {
		t.Error(fmt.Sprint("dropped ", s.dropped))
	}
}
