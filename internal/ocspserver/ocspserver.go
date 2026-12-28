// Package ocspserver answers OCSP requests (RFC 6960) over plain HTTP for
// the CAs of every database kept open in the background. All CAs share one
// address, <base URL>/ocsp: a request names its CA by hashes of the CA's
// name and key.
//
// Responses are signed by each CA's responder certificate, never by the CA
// itself, and made from an index in memory (store.OCSPIndex), so a request
// reads neither the database nor a CA's key.
package ocspserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mailsvb/openkca/internal/background"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/ocsp"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/store"
)

const (
	// Validity is how long a client may use a response (nextUpdate): long
	// enough for servers that staple it to get over an outage.
	Validity = 12 * time.Hour
	// MaxAge is how long HTTP caches may keep a response: short, so that a
	// revocation reaches clients behind them quickly.
	MaxAge = 5 * time.Minute

	maxRequest = 16 << 10 // octets
	cacheTime  = time.Hour
	cacheSize  = 10000
	signWait   = 3 * time.Second

	removeFromCRL = 8
)

// Handler is the OCSP responder.
type Handler struct {
	// Indexes returns the databases' indexes; a nil one is not ready yet.
	Indexes func() []*store.OCSPIndex
	Log     *slog.Logger

	slots chan struct{} // signatures made at the same time
	now   func() time.Time

	mu     sync.Mutex
	cached []*store.OCSPIndex // what the cache was made from
	cache  map[string]response
	warned map[string]bool // CAs found in two databases
}

// New returns the responder for the background databases.
func New(bg *background.Holder, log *slog.Logger) *Handler {
	return NewFor(func() []*store.OCSPIndex {
		var out []*store.OCSPIndex
		for _, d := range bg.Databases() {
			out = append(out, d.OCSP())
		}
		return out
	}, log)
}

// NewFor returns the responder for the indexes the function returns.
func NewFor(indexes func() []*store.OCSPIndex, log *slog.Logger) *Handler {
	return &Handler{Indexes: indexes, Log: log, slots: make(chan struct{}, max(2, runtime.GOMAXPROCS(0))), now: time.Now,
		cache: map[string]response{}, warned: map[string]bool{}}
}

// response is a DER OCSPResponse and what its HTTP headers need.
type response struct {
	der              []byte
	this, next, made time.Time
	cacheable        bool // the same for everyone who asks the same
}

func failure(status int) response { return response{der: ocsp.Error(status)} }

// IsPath reports whether a URL path is the responder's: a path ending in
// /ocsp (POST) or with a request after /ocsp/ (GET). A base URL may have a
// path of its own in front.
func IsPath(path string) bool {
	return strings.HasSuffix(path, pki.OCSPPath) || strings.Contains(path, pki.OCSPPath+"/")
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	var in *ocsp.Request
	var err error
	switch r.Method {
	case http.MethodPost:
		body, rerr := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequest))
		if rerr != nil {
			var big *http.MaxBytesError
			if !errors.As(rerr, &big) {
				return // the client is gone
			}
			h.write(w, r, failure(ocsp.MalformedRequest))
			return
		}
		in, err = ocsp.ParseRequest(body)
	case http.MethodGet, http.MethodHead:
		in, err = requestFromPath(r.URL.EscapedPath())
	default:
		w.Header().Set("Allow", "GET, HEAD, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err != nil {
		h.Log.Debug("OCSP request refused", "client", r.RemoteAddr, "err", err)
		h.write(w, r, failure(ocsp.MalformedRequest))
		return
	}
	h.write(w, r, h.answer(r.Context(), in))
}

// requestFromPath reads the request of a GET: base64 after /ocsp/, which
// may itself contain slashes. path is still escaped: clients differ in
// what they escape.
func requestFromPath(path string) (*ocsp.Request, error) {
	err := ocsp.ErrMalformed
	for rest := path; ; {
		_, after, ok := strings.Cut(rest, pki.OCSPPath+"/")
		if !ok {
			return nil, err
		}
		rest = "/" + after // a base URL may contain /ocsp/ itself
		s, uerr := url.PathUnescape(after)
		if uerr != nil {
			continue
		}
		s = strings.TrimRight(strings.ReplaceAll(s, " ", "+"), "=")
		der, derr := base64.RawStdEncoding.DecodeString(s)
		if derr != nil {
			continue
		}
		in, perr := ocsp.ParseRequest(der)
		if perr == nil {
			return in, nil
		}
		err = perr
	}
}

func (h *Handler) write(w http.ResponseWriter, r *http.Request, p response) {
	hd := w.Header()
	hd.Set("Content-Type", "application/ocsp-response")
	hd.Set("Content-Length", strconv.Itoa(len(p.der)))
	if p.cacheable {
		// RFC 9919, 7.2 (as RFC 5019, 6.2).
		sum := sha256.Sum256(p.der)
		hd.Set("ETag", `"`+hex.EncodeToString(sum[:])+`"`)
		hd.Set("Last-Modified", p.this.UTC().Format(http.TimeFormat))
		hd.Set("Expires", p.next.UTC().Format(http.TimeFormat))
		hd.Set("Cache-Control", "max-age="+strconv.Itoa(int(MaxAge/time.Second))+", public, no-transform, must-revalidate")
	} else {
		hd.Set("Cache-Control", "no-cache, must-revalidate")
	}
	if r.Method != http.MethodHead {
		io.Copy(w, bytes.NewReader(p.der))
	}
}

// answer returns the response to a request.
func (h *Handler) answer(ctx context.Context, in *ocsp.Request) response {
	indexes := h.Indexes()
	find := func(c ocsp.CertID) []*store.OCSPIssuer {
		var out []*store.OCSPIssuer
		if c.Hash == 0 {
			return nil
		}
		for _, x := range indexes {
			if i := x.Issuer(c.Key()); i != nil {
				out = append(out, i)
			}
		}
		return out
	}
	// The first certificate's CA signs; about other CAs' certificates its
	// responder has nothing to say.
	issuers := find(in.Certs[0])
	if len(issuers) == 0 {
		if slices.Contains(indexes, nil) {
			return failure(ocsp.TryLater) // OpenKCA has just started
		}
		return failure(ocsp.Unauthorized)
	}
	signer := issuers[0]
	if len(issuers) > 1 {
		h.warnTwice(signer)
	}
	now := h.now().UTC().Truncate(time.Second)
	if !now.Before(signer.Responder.NotAfter) {
		return failure(ocsp.Unauthorized)
	}

	key := ""
	if in.Nonce == nil {
		for _, c := range in.Certs {
			key += string(c.Raw)
		}
		if p, ok := h.lookup(key, indexes, now); ok {
			return p
		}
	}
	out := ocsp.Response{Produced: now, ThisUpdate: now, NextUpdate: now.Add(Validity), Nonce: in.Nonce,
		Responder: signer.Responder, Key: signer.Key, Hash: pki.HashAuto}
	if out.NextUpdate.After(signer.Responder.NotAfter) {
		out.NextUpdate = signer.Responder.NotAfter
	}
	known := true
	for n, c := range in.Certs {
		a := ocsp.Answer{Cert: c, Status: ocsp.Unknown}
		mine := issuers
		if n > 0 {
			mine = find(c)
		}
		if len(mine) > 0 && mine[0].Identity == signer.Identity {
			a = status(c, mine)
			if a.Status == ocsp.Unknown {
				switch signer.Unknown {
				case db.OCSPUnauthorized:
					return failure(ocsp.Unauthorized)
				case db.OCSPRevoked:
					// RFC 6960, 2.2: this time and reason.
					a = ocsp.Answer{Cert: c, Status: ocsp.Revoked, Revoked: time.Unix(0, 0), Reason: 6, Extended: true}
				}
			}
		}
		known = known && a.Status != ocsp.Unknown && !a.Extended
		out.Answers = append(out.Answers, a)
	}

	// Signing is the costly part: a flood waits here, not on the CPU.
	wait, cancel := context.WithTimeout(ctx, signWait)
	defer cancel()
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	case <-wait.Done():
		return failure(ocsp.TryLater)
	}
	der, err := ocsp.Sign(out)
	if err != nil {
		h.Log.Error("signing an OCSP response failed", "ca", signer.Name, "err", err)
		return failure(ocsp.InternalError)
	}
	p := response{der: der, this: out.ThisUpdate, next: out.NextUpdate, made: now, cacheable: known && in.Nonce == nil && len(in.Certs) == 1}
	if p.cacheable {
		h.keep(key, indexes, p)
	}
	return p
}

// status combines what the databases that hold the CA know of a
// certificate: revoked in one of them is revoked.
func status(c ocsp.CertID, issuers []*store.OCSPIssuer) ocsp.Answer {
	a := ocsp.Answer{Cert: c, Status: ocsp.Unknown}
	serial := pki.SerialHex(c.Serial)
	for _, i := range issuers {
		issued, rev := i.Status(serial)
		switch {
		case rev != nil:
			if a.Status != ocsp.Revoked || rev.Date.Before(a.Revoked) {
				a.Status, a.Revoked, a.Reason = ocsp.Revoked, rev.Date, rev.ReasonBit
				if a.Reason == removeFromCRL {
					a.Reason = 0 // means something in a delta CRL only
				}
			}
		case issued && a.Status == ocsp.Unknown:
			a.Status = ocsp.Good
		}
	}
	return a
}

func (h *Handler) warnTwice(i *store.OCSPIssuer) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.warned[i.Identity] {
		h.warned[i.Identity] = true
		h.Log.Warn("a CA is in two databases kept open in the background: OCSP answers revoked if either says so", "ca", i.Name)
	}
}

// The cache holds the responses made from the current indexes: any change
// to a database empties it.
func (h *Handler) lookup(key string, indexes []*store.OCSPIndex, now time.Time) (response, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !slices.Equal(h.cached, indexes) {
		clear(h.cache)
		h.cached = indexes
	}
	p, ok := h.cache[key]
	return p, ok && now.Sub(p.made) < cacheTime && now.Add(MaxAge).Before(p.next)
}

func (h *Handler) keep(key string, indexes []*store.OCSPIndex, p response) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !slices.Equal(h.cached, indexes) {
		return // a change overtook it
	}
	if len(h.cache) >= cacheSize {
		clear(h.cache)
	}
	h.cache[key] = p
}
