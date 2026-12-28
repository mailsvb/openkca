// Package pubserve is the plain HTTP server for what package publish
// writes: each CA's newest CRL and its certificate, addressed by the CA's
// authority ID, the same URLs OpenKCA puts into CRL distribution points and
// authority information access:
//
//	GET /<authority ID>.crl   the CRL (DER, application/pkix-crl)
//	GET /<authority ID>.crt   the CA certificate (DER, application/pkix-cert)
//	GET /<authority ID>.pem   the CA certificate (PEM)
//
// and passes on what goes to the OCSP responder (package ocspserver):
//
//	GET, POST /ocsp
//
// Any path before the last element is ignored (base URLs may have one).
// Anything else is 404, methods other than GET and HEAD 405. The server
// reads the files from disk on every request, so it serves the CAs of all
// databases, open or not. It also watches the published CRLs' next update
// (Monitor).
package pubserve

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"log/slog"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mailsvb/openkca/internal/cadir"
	"github.com/mailsvb/openkca/internal/ocspserver"
	"github.com/mailsvb/openkca/internal/publish"
)

// MaxAge is how long clients and proxies may cache a response: short, so
// that a CRL re-signed after a revocation reaches them quickly.
const MaxAge = 5 * time.Minute

// Handler serves the published files below a data folder.
type Handler struct {
	Dir  string // the data folder
	Log  *slog.Logger
	OCSP http.Handler // answers OCSP requests (package ocspserver); nil = none
}

// find returns the newest file of one CA folder (authority IDs are unique,
// but a copied database file brings its CAs' IDs along).
func (h *Handler) find(id, file string) (string, os.FileInfo) {
	matches, _ := filepath.Glob(filepath.Join(h.Dir, cadir.Root, "*", id, file))
	var path string
	var info os.FileInfo
	for _, m := range matches {
		fi, err := os.Stat(m)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		if info == nil || fi.ModTime().After(info.ModTime()) {
			path, info = m, fi
		}
	}
	return path, info
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.OCSP != nil && ocspserver.IsPath(r.URL.EscapedPath()) {
		h.OCSP.ServeHTTP(w, r)
		return
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Only the last path element counts, so that a base URL with a path
	// (http://host/pki) works whether or not a proxy strips it.
	id, ext, _ := strings.Cut(path.Base(r.URL.Path), ".")
	if !cadir.IsUUID(id) {
		http.NotFound(w, r)
		return
	}
	var file, ctype string
	switch ext {
	case "crl":
		file, ctype = publish.CRLFile, "application/pkix-crl"
	case "crt":
		file, ctype = publish.CertFile, "application/pkix-cert"
	case "pem":
		file, ctype = publish.CertFile, "application/x-pem-file"
	default:
		http.NotFound(w, r)
		return
	}
	file, fi := h.find(id, file)
	if file == "" {
		http.NotFound(w, r)
		return
	}
	data, err := os.ReadFile(file)
	if err != nil {
		h.Log.Error("reading a published file failed", "path", file, "err", err)
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	if ext == "pem" {
		data = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: data})
	}
	sum := sha256.Sum256(data)
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("ETag", `"`+hex.EncodeToString(sum[:16])+`"`)
	w.Header().Set("Cache-Control", "public, max-age="+strconv.Itoa(int(MaxAge/time.Second)))
	http.ServeContent(w, r, "", fi.ModTime(), bytes.NewReader(data))
}

// NewServer returns the plain HTTP server for h with conservative limits.
func NewServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
}

// WarnFraction is the share of a CRL's validity (thisUpdate to nextUpdate)
// after which it is reported as expiring, like the certificates' default
// expiry warning (cert_expiry 80%). Automatically signed CRLs are renewed
// at half their validity, so they never reach it.
const WarnFraction = 0.8

// warnAt returns when a CRL is reported as expiring. A CRL without a
// usable validity span is only reported once it has expired.
func warnAt(l *x509.RevocationList) time.Time {
	span := l.NextUpdate.Sub(l.ThisUpdate)
	if l.ThisUpdate.IsZero() || span <= 0 {
		return l.NextUpdate
	}
	return l.ThisUpdate.Add(time.Duration(float64(span) * WarnFraction))
}

// Alert reports a published CRL that expires soon or has expired.
type Alert struct {
	DB          string // the database's name (its folder below ca/)
	AuthorityID string
	Issuer      string // the CRL issuer's name
	NextUpdate  time.Time
	Expired     bool
}

// Monitor checks the published CRLs of all databases.
type Monitor struct {
	Dir string
	Log *slog.Logger

	scanMu sync.Mutex // one scan at a time, so the newest result wins
	mu     sync.Mutex
	alerts []Alert
}

// Check reads every published CRL and returns those past WarnFraction of
// their validity or expired, expired ones first. It also keeps them for
// Alerts and logs them.
func (m *Monitor) Check(now time.Time) []Alert {
	out := m.scan(now)
	for _, a := range out {
		if a.Expired {
			m.Log.Error("published CRL has expired", "db", a.DB, "ca", a.Issuer, "authority", a.AuthorityID, "next_update", a.NextUpdate)
		} else {
			m.Log.Warn("published CRL expires soon", "db", a.DB, "ca", a.Issuer, "authority", a.AuthorityID, "next_update", a.NextUpdate)
		}
	}
	return out
}

// Refresh checks again at once without logging, for Alerts to reflect a
// CRL just published.
func (m *Monitor) Refresh() {
	m.scan(time.Now())
}

// scan is Check without logging.
func (m *Monitor) scan(now time.Time) []Alert {
	m.scanMu.Lock()
	defer m.scanMu.Unlock()
	matches, _ := filepath.Glob(filepath.Join(m.Dir, cadir.Root, "*", "*", publish.CRLFile))
	var out []Alert
	for _, p := range matches {
		id := filepath.Base(filepath.Dir(p))
		if !cadir.IsUUID(id) {
			continue
		}
		der, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		l, err := x509.ParseRevocationList(der)
		if err != nil || l.NextUpdate.IsZero() {
			continue
		}
		if now.Before(warnAt(l)) {
			continue
		}
		out = append(out, Alert{DB: filepath.Base(filepath.Dir(filepath.Dir(p))), AuthorityID: id, Issuer: l.Issuer.String(),
			NextUpdate: l.NextUpdate, Expired: !now.Before(l.NextUpdate)})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Expired != out[j].Expired {
			return out[i].Expired
		}
		return out[i].NextUpdate.Before(out[j].NextUpdate)
	})
	m.mu.Lock()
	m.alerts = out
	m.mu.Unlock()
	return out
}

// Alerts returns the result of the last Check.
func (m *Monitor) Alerts() []Alert {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Alert(nil), m.alerts...)
}

// Run checks at once and then every interval until ctx ends.
func (m *Monitor) Run(ctx context.Context, interval time.Duration) {
	m.Check(time.Now())
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.Check(time.Now())
		}
	}
}
