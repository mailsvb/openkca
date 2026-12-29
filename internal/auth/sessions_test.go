package auth

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestClientKey(t *testing.T) {
	for ip, want := range map[string]string{
		"192.0.2.7":            "192.0.2.7",
		"::ffff:192.0.2.7":     "192.0.2.7",
		"2001:db8:1:2:3:4:5:6": "2001:db8:1:2::/64",
		"2001:db8:1:2::1":      "2001:db8:1:2::/64",
		"2001:db8:1:3::1":      "2001:db8:1:3::/64",
		"fe80::1%eth0":         "fe80::/64",
		"not an address":       "not an address",
	} {
		if got := ClientKey(ip); got != want {
			t.Errorf("%s: %s, want %s", ip, got, want)
		}
	}
}

func TestLimiterTake(t *testing.T) {
	l := NewLimiter(5, time.Minute)
	var n atomic.Int32
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			if l.Take("a") {
				n.Add(1)
			}
		})
	}
	wg.Wait()
	if n.Load() != 5 || !l.Blocked("a") || l.Blocked("b") {
		t.Fatalf("%d attempts let through", n.Load())
	}
	l.Forgive("a")
	if !l.Take("a") || l.Take("a") {
		t.Fatal("a forgiven attempt does not free one")
	}
	l.Reset("a")
	if l.Forgive("a"); l.Blocked("a") || len(l.m) != 0 {
		t.Fatal("not reset")
	}
}

func TestSessionsEnd(t *testing.T) {
	s := NewSessions(time.Hour)
	s.Max = 10 * time.Hour
	ended := map[string]string{}
	s.OnEnd = func(ss *ServerSession, reason string) { ended[ss.Method] = reason }
	tokens := map[string]string{}
	add := func(actor, passkey string, created, seen time.Duration) *ServerSession {
		ss, token := s.Create(Login{Method: actor, Passkey: passkey, Client: "192.0.2.1"})
		tokens[actor] = token
		ss.created, ss.lastSeen = time.Now().Add(-created), time.Now().Add(-seen)
		return ss
	}
	// In use all the time, but signed in too long ago.
	if add("old", "", 11*time.Hour, time.Minute); s.Get(tokens["old"]) != nil {
		t.Error("a session outlives its maximum")
	}
	add("idle", "", 2*time.Hour, 2*time.Hour)
	add("swept", "", 11*time.Hour, time.Minute)
	keep := add("keep", "k1", 9*time.Hour, time.Minute)
	add("lost", "k1", time.Hour, time.Minute)
	out := add("out", "", 0, 0)
	s.Sweep()
	if n := s.EndWhere("passkey removed", func(ss *ServerSession) bool { return ss.Passkey == "k1" && ss.ID != keep.ID }); n != 1 {
		t.Errorf("%d sessions ended", n)
	}
	s.End(out.ID)
	want := map[string]string{"old": EndMax, "idle": EndIdle, "swept": EndMax, "lost": "passkey removed", "out": EndLogout}
	for a, r := range want {
		if ended[a] != r {
			t.Errorf("%s: %q, want %q", a, ended[a], r)
		}
	}
	if len(ended) != len(want) || s.Get(tokens["keep"]) == nil {
		t.Errorf("ended: %v", ended)
	}
}

// The server keeps only a hash of the token, which is no token itself.
func TestSessionToken(t *testing.T) {
	s := NewSessions(time.Hour)
	ss, token := s.Create(Login{Method: "password"})
	if ss.ID == token || s.Get(token) != ss || s.Get(ss.ID) != nil || s.Get("") != nil {
		t.Fatal("a session's ID works as its token")
	}
	for id := range s.m {
		if id == token {
			t.Fatal("the token is stored")
		}
	}
}

func TestSessionsLeft(t *testing.T) {
	s := NewSessions(time.Hour)
	s.Max = 10 * time.Hour
	ss, token := s.Create(Login{})
	ss.lastSeen = time.Now().Add(-50 * time.Minute)
	if s.Look(token) != ss {
		t.Fatal("gone")
	}
	if left, extends := s.Left(ss); !extends || left > 11*time.Minute {
		t.Fatalf("after looking: %v %v", left, extends)
	}
	s.Get(token)
	if left, extends := s.Left(ss); !extends || left < 59*time.Minute {
		t.Fatalf("after using: %v %v", left, extends)
	}
	ss.created = time.Now().Add(-9*time.Hour - 30*time.Minute)
	if left, extends := s.Left(ss); extends || left > 31*time.Minute {
		t.Fatalf("near the maximum: %v %v", left, extends)
	}
	if l := s.List(); len(l) != 1 || l[0].ID != ss.ID {
		t.Fatalf("list: %+v", l)
	}
}
