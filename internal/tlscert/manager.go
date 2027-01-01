package tlscert

import (
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mailsvb/openkca/internal/config"
)

const (
	// checkEvery is how often the files are looked at for changes.
	checkEvery = time.Minute
	// reloadEvery is how often they are read again anyway: certificates
	// expire without a change.
	reloadEvery = time.Hour
)

// Result says how good the configured certificates are.
type Result struct {
	// Configured is false when there are no settings: the self-issued
	// certificate is used.
	Configured bool
	// Err is why the certificate cannot be served.
	Err error
	// Faults are why clients will refuse it: it expired, or is for
	// something else.
	Faults []error
	// PQC is why the ML-DSA certificate is not used, nil when it is, and
	// when there is none.
	PQC error
}

// Valid reports whether HTTPS works with the settings.
func (r Result) Valid() bool { return r.Err == nil && len(r.Faults) == 0 }

// certs are the certificates in use.
type certs struct {
	classic, pqc *pair // pqc is nil without a usable one
}

// loadAll reads the certificates g configures. Without a classic one, that
// is the self-issued one of dataDir, or nil when that is "".
func loadAll(g config.General, dataDir string, now time.Time) (certs, Result) {
	var c certs
	var r Result
	if f := g.Certificate(); !f.Empty() {
		r.Configured = true
		if c.classic, r.Err = load(f, false, now); r.Err != nil {
			return c, r
		}
		r.Faults = c.classic.faults
		if r.Err = checkSuites(g.TLSPolicy.CipherSuites, c.classic.cert, "the certificate in general.tls_cert"); r.Err != nil {
			return c, r
		}
	} else if r.Err = checkSuites(g.TLSPolicy.CipherSuites, nil, "the self-issued certificate"); r.Err != nil {
		return c, r
	} else if dataDir != "" {
		cert, err := selfIssued(dataDir, now)
		if err != nil {
			r.Err = err
			return c, r
		}
		c.classic = &pair{cert: cert, until: cert.Leaf.NotAfter}
	}
	if f := g.PQCCertificate(); !f.Empty() {
		r.Configured = true
		c.pqc, r.PQC = loadPQC(g, f, c.classic, now)
	}
	return c, r
}

func loadPQC(g config.General, f config.CertFiles, classic *pair, now time.Time) (*pair, error) {
	p, err := load(f, true, now)
	if err != nil {
		return nil, err
	}
	if len(p.faults) > 0 {
		return nil, errors.Join(p.faults...)
	}
	if classic != nil {
		// The CA of the cross certificate may have others above it.
		p.chain(slices.Concat(classic.path, classic.cas), now)
	}
	if !g.TLSPQCWithoutCross && (classic == nil || !p.crossed(classic)) {
		return nil, fmt.Errorf("general.%scert: clients that trust only the CA of general.tls_cert would refuse it. "+
			"Add a cross certificate to %sca, its root CA's key certified by that CA, or set tls_pqc_without_cross to true", f.Prefix, f.Prefix)
	}
	return p, nil
}

// Check reads the certificates g configures and says how good they are.
func Check(g config.General) Result {
	_, r := loadAll(g, "", time.Now())
	return r
}

// Manager has the certificates for the HTTPS servers and reads their files
// again when they change.
type Manager struct {
	g       config.General
	dataDir string

	mu sync.RWMutex
	certs

	// for Refresh only
	refresh sync.Mutex
	logged  string // what was last warned about
}

// New loads the certificates g configures, or the self-issued one, which is
// in the state folder of dataDir. It fails when there is nothing to serve
// HTTPS with, and logs what else is wrong.
func New(dataDir string, g config.General) (*Manager, error) {
	m := &Manager{g: g, dataDir: dataDir}
	return m, m.Refresh()
}

// Refresh reads the certificates again. When that fails those in use stay.
func (m *Manager) Refresh() error {
	m.refresh.Lock()
	defer m.refresh.Unlock()
	c, r := loadAll(m.g, m.dataDir, time.Now())
	if r.Err != nil {
		return r.Err
	}
	m.warn(r)
	m.mu.Lock()
	m.certs = c
	m.mu.Unlock()
	return nil
}

// warn logs what is wrong, once until that changes.
func (m *Manager) warn(r Result) {
	var l []string
	for _, err := range r.Faults {
		l = append(l, err.Error())
	}
	if r.PQC != nil {
		l = append(l, r.PQC.Error())
	}
	all := strings.Join(l, "\n")
	if all == m.logged {
		return
	}
	m.logged = all
	for _, err := range r.Faults {
		slog.Warn("clients will refuse the HTTPS certificate", "reason", err)
	}
	if r.PQC != nil {
		slog.Warn("the ML-DSA certificate for HTTPS is not used", "reason", r.PQC)
	}
	if all == "" {
		slog.Info("the HTTPS certificates are in order again")
	}
}

// state identifies the content of the files without reading them.
func (m *Manager) state() string {
	var b strings.Builder
	for _, f := range []config.CertFiles{m.g.Certificate(), m.g.PQCCertificate()} {
		for _, name := range []string{f.Cert, f.Key, f.CA, f.CertPW.File, f.KeyPW.File, f.CAPW.File} {
			path, err := config.Secret{File: name}.Path()
			if name == "" || err != nil {
				continue
			}
			if fi, err := os.Stat(path); err == nil {
				fmt.Fprintf(&b, "%s %d %d\n", name, fi.Size(), fi.ModTime().UnixNano())
			}
		}
	}
	return b.String()
}

// Watch reads the certificates again when their files changed, and every
// hour, until stop is closed.
func (m *Manager) Watch(stop <-chan struct{}) { m.watch(stop, checkEvery) }

func (m *Manager) watch(stop <-chan struct{}, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	seen, last := m.state(), time.Now()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		state := m.state()
		changed := state != seen
		if !changed && time.Since(last) < reloadEvery {
			continue
		}
		seen, last = state, time.Now()
		if err := m.Refresh(); err != nil {
			slog.Error("reading the HTTPS certificate again failed, the one before stays in use", "err", err)
		} else if changed {
			slog.Info("read the HTTPS certificates again", m.Describe()...)
		}
	}
}

// GetCertificate implements tls.Config.GetCertificate: the ML-DSA
// certificate for the clients that can check its signature and ask for one
// of its names, the other one for the rest.
func (m *Manager) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.mu.RLock()
	c := m.certs
	m.mu.RUnlock()
	if c.pqc != nil && time.Now().Before(c.pqc.until) && hello.SupportsCertificate(c.pqc.cert) == nil {
		return c.pqc.cert, nil
	}
	return c.classic.cert, nil
}

// Leaf returns the current certificate, not the ML-DSA one.
func (m *Manager) Leaf() *x509.Certificate {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.classic.cert.Leaf
}

// Describe returns the certificates in use as attributes for the log.
func (m *Manager) Describe() []any {
	m.mu.RLock()
	defer m.mu.RUnlock()
	leaf := m.classic.cert.Leaf
	l := []any{"cert", leaf.Subject.CommonName, "expires", leaf.NotAfter.Format(time.DateOnly)}
	if m.pqc != nil {
		leaf := m.pqc.cert.Leaf
		l = append(l, "pqc_cert", leaf.Subject.CommonName, "pqc_key", leaf.PublicKey.(*mldsa.PublicKey).Parameters().String(),
			"pqc_expires", leaf.NotAfter.Format(time.DateOnly))
	}
	return l
}
