package main

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// terminal is a pseudo terminal that stands for the one the command runs in:
// while a test has it, it is stdin and stderr.
type terminal struct {
	t      *testing.T
	master *os.File
	out    syncBuffer
	seen   int // of out, by expect
	done   chan error
}

func newTerminal(t *testing.T) *terminal {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skip("no pseudo terminal:", err)
	}
	if err := unix.IoctlSetPointerInt(int(m.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(int(m.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	s, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	tt := &terminal{t: t, master: m}
	read := make(chan struct{})
	go func() {
		defer close(read)
		b := make([]byte, 4096)
		for {
			n, err := m.Read(b)
			tt.out.Write(b[:n])
			if err != nil {
				return // the other side is closed
			}
		}
	}()
	in, errOut := os.Stdin, os.Stderr
	os.Stdin, os.Stderr = s, s
	t.Cleanup(func() {
		os.Stdin, os.Stderr = in, errOut
		if t.Failed() {
			return // the command may still wait for an answer
		}
		s.Close()
		<-read
		m.Close()
	})
	return tt
}

// run starts a command that the test then talks to.
func (tt *terminal) run(f func() error) *terminal {
	tt.done = make(chan error, 1)
	go func() { tt.done <- f() }()
	return tt
}

// end waits for the command.
func (tt *terminal) end() error {
	tt.t.Helper()
	select {
	case err := <-tt.done:
		return err
	case <-time.After(30 * time.Second):
		tt.t.Fatalf("the command still waits:\n%s", tt.out.String())
		return nil
	}
}

func (tt *terminal) until(what string, ok func() bool) {
	tt.t.Helper()
	for end := time.Now().Add(30 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			tt.t.Fatalf("no %s in:\n%s", what, tt.out.String())
		}
	}
}

// expect waits for text after what was expected before.
func (tt *terminal) expect(text string) *terminal {
	tt.t.Helper()
	tt.until(fmt.Sprintf("%q", text), func() bool {
		s := tt.out.String()
		i := strings.Index(s[tt.seen:], text)
		if i < 0 {
			return false
		}
		tt.seen += i + len(text)
		return true
	})
	return tt
}

// answer waits for the prompt and types a line; "^D" ends the input.
func (tt *terminal) answer(prompt, line string) *terminal {
	tt.t.Helper()
	return tt.expect(prompt).enter(line)
}

// password answers a prompt that must not show what is typed.
func (tt *terminal) password(prompt, pw string) *terminal {
	tt.t.Helper()
	tt.expect(prompt)
	tt.until("prompt without echo", func() bool {
		s, err := unix.IoctlGetTermios(int(tt.master.Fd()), unix.TCGETS)
		if err != nil {
			tt.t.Fatal(err)
		}
		return s.Lflag&unix.ECHO == 0
	})
	tt.enter(pw)
	if pw != "" && strings.Contains(tt.out.String(), pw) {
		tt.t.Errorf("the password is on the screen:\n%s", tt.out.String())
	}
	return tt
}

func (tt *terminal) enter(line string) *terminal {
	tt.t.Helper()
	b := line + "\n"
	if line == "^D" {
		b = "\x04"
	}
	if _, err := tt.master.WriteString(b); err != nil {
		tt.t.Fatal(err)
	}
	return tt
}
