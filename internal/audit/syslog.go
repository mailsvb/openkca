package audit

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Syslog sends events to a syslog server (RFC 5424) over UDP (RFC 5426),
// TCP with octet counting (RFC 6587) or TLS (RFC 5425). The message is the
// event as JSON, with its ID, hash and log, so that the receiver's copy
// shows what is missing and can be compared with the log.
//
// Send never blocks: events wait in a queue while the server cannot be
// reached. When the queue is full, events are dropped and counted in the
// server's log; they stay in the audit log.
type Syslog struct {
	network string // "udp", "tcp" or "tls"
	addr    string
	tls     *tls.Config
	host    string
	log     *slog.Logger

	queue chan []byte
	quit  chan struct{} // closed by Close: send what is queued, then stop
	done  chan struct{}

	mu      sync.Mutex
	dropped int
}

const (
	syslogQueue    = 4096
	syslogTimeout  = 10 * time.Second
	syslogFacility = 13 // log audit
	syslogNotice   = 5
	syslogWarning  = 4
)

// syslogRetry is the first pause after a failed connection; it doubles up
// to a minute (a variable for tests).
var syslogRetry = time.Second

// ParseSyslog splits udp://host[:514], tcp://host[:514] or
// tls://host[:6514].
func ParseSyslog(address string) (network, addr string, err error) {
	u, err := url.Parse(strings.TrimSpace(address))
	if err != nil {
		return "", "", err
	}
	port := "514"
	switch u.Scheme {
	case "udp", "tcp":
	case "tls":
		port = "6514"
	default:
		return "", "", fmt.Errorf("%q must begin with udp://, tcp:// or tls://", address)
	}
	if u.Hostname() == "" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", "", fmt.Errorf("%q must be a scheme, a host and an optional port", address)
	}
	if p := u.Port(); p != "" {
		port = p
	}
	return u.Scheme, net.JoinHostPort(u.Hostname(), port), nil
}

// NewSyslog starts sending to address (see ParseSyslog). caFile holds the
// PEM certificates a TLS server's certificate is checked against; "" uses
// the system's.
func NewSyslog(address, caFile string, log *slog.Logger) (*Syslog, error) {
	network, addr, err := ParseSyslog(address)
	if err != nil {
		return nil, err
	}
	s := &Syslog{network: network, addr: addr, log: log, queue: make(chan []byte, syslogQueue),
		quit: make(chan struct{}), done: make(chan struct{})}
	if s.host, err = os.Hostname(); err != nil || s.host == "" {
		s.host = "-"
	}
	if network == "tls" {
		s.tls = &tls.Config{MinVersion: tls.VersionTLS12}
		if caFile != "" {
			pem, err := os.ReadFile(caFile)
			if err != nil {
				return nil, err
			}
			s.tls.RootCAs = x509.NewCertPool()
			if !s.tls.RootCAs.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("%s holds no PEM certificate", caFile)
			}
		}
	}
	go s.run()
	return s, nil
}

func header(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if r <= ' ' || r > '~' {
			return '_'
		}
		return r
	}, s)
	if len(s) > limit {
		s = s[:limit]
	}
	if s == "" {
		return "-"
	}
	return s
}

func (s *Syslog) message(log string, e Event) ([]byte, error) {
	body, err := e.JSON(log)
	if err != nil {
		return nil, err
	}
	severity := syslogNotice
	if e.Failed() {
		severity = syslogWarning
	}
	// RFC 5424 allows at most six digits after the second.
	h := fmt.Sprintf("<%d>1 %s %s openkca %d %s - ", syslogFacility*8+severity, e.At.UTC().Format("2006-01-02T15:04:05.000000Z"),
		header(s.host, 255), os.Getpid(), header(e.Action, 32))
	return append([]byte(h), body...), nil
}

// Send queues an event; it is a Sink.
func (s *Syslog) Send(log string, e Event) {
	m, err := s.message(log, e)
	if err != nil {
		s.log.Error("audit event cannot be sent to syslog", "log", log, "id", e.ID, "err", err)
		return
	}
	select {
	case s.queue <- m:
	default:
		s.mu.Lock()
		s.dropped++
		n := s.dropped
		s.mu.Unlock()
		if n == 1 {
			s.log.Error("syslog queue is full: audit events are not sent (they are in the audit log)", "server", s.addr)
		}
	}
}

func (s *Syslog) dial() (net.Conn, error) {
	d := &net.Dialer{Timeout: syslogTimeout}
	if s.network == "tls" {
		c, err := tls.DialWithDialer(d, "tcp", s.addr, s.tls)
		if err != nil {
			return nil, err // not c: a nil *tls.Conn is no nil net.Conn
		}
		return c, nil
	}
	return d.Dial(s.network, s.addr)
}

func (s *Syslog) write(c net.Conn, m []byte) error {
	c.SetWriteDeadline(time.Now().Add(syslogTimeout))
	if s.network != "udp" {
		m = append([]byte(strconv.Itoa(len(m))+" "), m...)
	}
	_, err := c.Write(m)
	return err
}

// watch closes c once the server has closed its side: without reading, a
// message written into such a connection would be lost unnoticed.
func watch(c net.Conn) <-chan struct{} {
	gone := make(chan struct{})
	go func() {
		defer close(gone)
		b := make([]byte, 256)
		for {
			if _, err := c.Read(b); err != nil {
				c.Close()
				return
			}
		}
	}()
	return gone
}

func (s *Syslog) run() {
	defer close(s.done)
	var c net.Conn
	var gone <-chan struct{}
	defer func() {
		if c != nil {
			c.Close()
		}
	}()
	pause := syslogRetry
	down := false
	// deliver sends one message, connecting as often as it takes; false
	// when Close ran out of patience.
	deliver := func(m []byte) bool {
		for {
			if c != nil && gone != nil {
				select {
				case <-gone:
					c, gone = nil, nil
				default:
				}
			}
			var err error
			if c == nil {
				if c, err = s.dial(); err == nil && s.network != "udp" {
					gone = watch(c)
				}
			}
			if err == nil {
				if err = s.write(c, m); err == nil {
					if down {
						s.mu.Lock()
						n := s.dropped
						s.dropped = 0
						s.mu.Unlock()
						s.log.Info("syslog server reached again", "server", s.addr, "events_not_sent", n)
					}
					down, pause = false, syslogRetry
					return true
				}
			}
			if c != nil {
				c.Close()
				c, gone = nil, nil
			}
			var ne net.Error
			if s.network == "udp" && !errors.As(err, &ne) {
				s.log.Error("audit event not sent to syslog", "server", s.addr, "err", err)
				return true
			}
			if !down {
				s.log.Error("sending audit events to syslog failed; they are kept and sent later", "server", s.addr, "err", err)
				down = true
			}
			if s.network == "udp" && strings.Contains(err.Error(), "message too long") {
				return true // no later try would fit
			}
			select {
			case <-s.quit:
				return false
			case <-time.After(pause):
			}
			pause = min(2*pause, time.Minute)
		}
	}
	for {
		select {
		case m := <-s.queue:
			if !deliver(m) {
				return
			}
		case <-s.quit:
			for {
				select {
				case m := <-s.queue:
					if !deliver(m) {
						return
					}
				default:
					return
				}
			}
		}
	}
}

// Close sends what is queued, as long as the server can be reached and ctx
// lasts, and ends the connection. Send must not be called any more.
func (s *Syslog) Close(ctx context.Context) {
	if s == nil {
		return
	}
	close(s.quit)
	select {
	case <-s.done:
	case <-ctx.Done():
	}
}
