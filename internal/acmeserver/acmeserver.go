// Package acmeserver serves the ACME connectors (RFC 8555) of the databases
// OpenKCA holds open in the background, at /acme/<label>/. Each connector
// is a server of its own, with its own directory and accounts.
//
// A connector signs with the database's background keyring, so it works
// only for a database configured with a password whose CA key is sealed
// with that keyring. Clients authenticate every request with a signature
// by their account's key. Every request must have reached OpenKCA, or the
// trusted proxy in front of it, over TLS.
package acmeserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/mailsvb/openkca/internal/acme"
	"github.com/mailsvb/openkca/internal/audit"
	"github.com/mailsvb/openkca/internal/auth"
	"github.com/mailsvb/openkca/internal/background"
	"github.com/mailsvb/openkca/internal/connector"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/store"
)

// PathPrefix is where the connectors are served.
const PathPrefix = "/acme/"

// maxBody limits a request body. A request for a certificate with
// an SLH-DSA key has up to 50 KB before its encodings.
const maxBody = 256 << 10

// Options configure a Handler. The request functions come from the web
// server, which knows the trusted proxies.
type Options struct {
	Background *background.Holder
	Log        *slog.Logger
	ClientIP   func(*http.Request) string
	Secure     func(*http.Request) bool
	// BaseURL is the address clients reach OpenKCA at ("https://ca.example.org"),
	// "" to take it from the request.
	BaseURL string
}

// Handler serves the ACME connectors.
type Handler struct {
	opt      Options
	find     *connector.Finder
	nonces   nonces
	requests requestLimit  // all requests per client IP
	badSigs  *auth.Limiter // refused signatures per client IP
	accounts *auth.Limiter // new accounts per client IP
	wake     chan struct{} // tells Run that a challenge waits to be checked
	now      func() time.Time
	// Replaced in tests: the connections of the checks, nil for real ones,
	// and when a failing check is repeated.
	dial   func(ctx context.Context, network, addr string) (net.Conn, error)
	timing func(acme.Config) timing
}

// New builds a handler.
func New(o Options) *Handler {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	o.BaseURL = strings.TrimSuffix(o.BaseURL, "/")
	h := &Handler{opt: o, badSigs: auth.NewLimiter(20, time.Minute), accounts: auth.NewLimiter(30, time.Hour),
		wake: make(chan struct{}, 1), now: time.Now, timing: timingOf}
	h.find = &connector.Finder{Background: o.Background, Type: db.ConnectorACME, Valid: validConfig,
		Now: func() time.Time { return h.now() }, Log: o.Log}
	return h
}

func validConfig(config string) bool {
	cfg, err := acme.Parse([]byte(config))
	return err == nil && len(cfg.Validate()) == 0
}

// Sweep forgets what the rate limits counted before their windows.
func (h *Handler) Sweep() {
	h.requests.sweep(h.now())
	h.badSigs.Sweep()
	h.accounts.Sweep()
}

// wakeUp has Run look for challenges to check.
func (h *Handler) wakeUp() {
	select {
	case h.wake <- struct{}{}:
	default:
	}
}

// Owners returns the background databases (store names) with an ACME
// connector labelled label.
func (h *Handler) Owners(ctx context.Context, label string) []string {
	return h.find.Owners(ctx, label)
}

// Problem reports why an ACME connector of a database cannot serve
// requests: "" when it can, else a reason code (see
// connector.Finder.Problem).
func (h *Handler) Problem(ctx context.Context, dbName string, snap *db.Snapshot, c *db.Connector) string {
	return h.find.Problem(ctx, dbName, snap, c)
}

// BaseURL returns the address of the connectors as the request r's client
// sees it.
func (h *Handler) BaseURL(r *http.Request) string {
	if h.opt.BaseURL != "" {
		return h.opt.BaseURL
	}
	return "https://" + r.Host
}

// TermsPath is where the web UI serves the built-in terms of service.
const TermsPath = "/tos"

// TermsURL returns the address of a connector's terms of service: its own,
// or the built-in ones.
func (h *Handler) TermsURL(r *http.Request, cfg acme.Config) string {
	if cfg.Terms != "" {
		return cfg.Terms
	}
	return h.BaseURL(r) + TermsPath
}

// request is one request to a connector.
type request struct {
	*http.Request
	w     http.ResponseWriter
	h     *Handler
	bg    *background.Database
	store *store.Handle
	snap  *db.Snapshot
	c     *db.Connector
	cfg   acme.Config
	base  string // the connector's URL, without a slash at the end
	path  string // below the connector: "new-order", "order/<id>", ...

	// Set for signed requests:
	jws     *acme.JWS
	key     *acme.JWK       // the signer's
	account *db.ACMEAccount // nil when signed with a key ("jwk")
}

func (q *request) acme() db.ACME { return q.store.DB.ACME() }

// url is the address of a resource of the connector.
func (q *request) url(parts ...string) string { return q.base + "/" + strings.Join(parts, "/") }

// ServeHTTP answers /acme/<label>/<resource>.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.Path, PathPrefix)
	label, path, _ := strings.Cut(rest, "/")
	if !ok || !store.ValidConnectorLabel(label) {
		http.NotFound(w, r)
		return
	}
	r = r.WithContext(audit.WithActor(audit.WithClient(r.Context(), h.opt.ClientIP(r)), fmt.Sprintf("connector %q", label)))
	w.Header().Set("Cache-Control", "no-store")
	q := &request{Request: r, w: w, h: h, path: path, base: h.BaseURL(r) + PathPrefix + label}
	err := q.serve(label)
	var p *problem
	switch {
	case err == nil:
		return
	case errors.As(err, &p):
		h.opt.Log.Debug("ACME request refused", "label", label, "path", path, "client", h.opt.ClientIP(r), "type", p.Type, "detail", p.Detail)
	default:
		h.opt.Log.Error("ACME request failed", "label", label, "path", path, "err", err)
		p = fail(http.StatusInternalServerError, "serverInternal", "internal error")
	}
	writeProblem(w, p)
}

// resources answer the signed requests, by the first part of the path;
// those with an ID get it.
var resources = map[string]struct {
	id    bool // followed by an ID
	byKey bool // may be signed with a key instead of an account
	serve func(q *request, id, sub string) error
}{
	"new-account": {byKey: true, serve: (*request).newAccount},
	"acct":        {id: true, serve: (*request).serveAccount},
	"key-change":  {serve: (*request).keyChange},
	"new-authz":   {serve: (*request).newAuthz},
	"new-order":   {serve: (*request).newOrder},
	"order":       {id: true, serve: (*request).serveOrder},
	"authz":       {id: true, serve: (*request).serveAuthorization},
	"chall":       {id: true, serve: (*request).serveChallenge},
	"cert":        {id: true, serve: (*request).serveCert},
	"revoke-cert": {serve: (*request).revokeCert},
}

func (q *request) serve(label string) error {
	if !q.h.opt.Secure(q.Request) {
		return fail(http.StatusForbidden, "malformed", "ACME requires HTTPS")
	}
	if wait := q.h.requests.take(auth.ClientKey(q.h.opt.ClientIP(q.Request)), q.h.now()); wait > 0 {
		q.w.Header().Set("Replay-Nonce", q.h.nonces.make(q.h.now()))
		return rateLimited("too many requests, try again later", wait)
	}
	name, rest, _ := strings.Cut(q.path, "/")
	id, sub, _ := strings.Cut(rest, "/")
	res, signed := resources[name]
	plain := q.path == "directory" || q.path == "new-nonce" || name == "renewal-info" && rest != ""
	if !plain && (!signed || res.id != (id != "") || !res.id && rest != "") {
		return notFound()
	}
	allowed := http.MethodPost
	if plain {
		allowed = "GET, HEAD"
	}
	if plain != (q.Method == http.MethodGet || q.Method == http.MethodHead) || !plain && q.Method != http.MethodPost {
		p := fail(http.StatusMethodNotAllowed, "malformed", "use %s", allowed)
		p.header = map[string]string{"Allow": allowed}
		return p
	}
	t, err := q.h.find.Lookup(q.Context(), label)
	switch {
	case errors.Is(err, connector.ErrNotFound):
		return fail(http.StatusNotFound, "malformed", "there is no ACME server %q", label)
	case err != nil:
		return unavailable()
	}
	q.bg, q.store, q.snap, q.c = t.DB, t.DB.Handle, t.Snap, t.C
	if q.cfg, err = acme.Parse([]byte(t.C.Config)); err != nil {
		return err
	}
	if q.path == "directory" {
		return q.directory()
	}
	if name == "renewal-info" {
		return q.renewalInfo(rest)
	}
	q.w.Header().Set("Link", `<`+q.url("directory")+`>;rel="index"`)
	q.w.Header().Set("Replay-Nonce", q.h.nonces.make(q.h.now()))
	if q.path == "new-nonce" {
		if q.Method == http.MethodGet {
			q.w.WriteHeader(http.StatusNoContent)
		}
		return nil
	}
	if err := q.verify(res.byKey, name == "revoke-cert"); err != nil {
		return err
	}
	return res.serve(q, id, sub)
}

// directory lists the resources (RFC 8555, 7.1.1).
func (q *request) directory() error {
	meta := map[string]any{"externalAccountRequired": q.cfg.EAB, "termsOfService": q.h.TermsURL(q.Request, q.cfg)}
	if q.hasProfiles() {
		meta["profiles"] = q.profiles()
	}
	if len(q.cfg.Names) > 0 {
		meta["caaIdentities"] = q.cfg.Names
		if slices.Contains(q.cfg.Challenges, acme.DNSPersist01) {
			meta["issuerDomainNames"] = q.cfg.Names
		}
	}
	return q.reply(http.StatusOK, map[string]any{
		"newNonce":   q.url("new-nonce"),
		"newAccount": q.url("new-account"),
		"newAuthz":   q.url("new-authz"),
		"newOrder":   q.url("new-order"),
		"revokeCert": q.url("revoke-cert"),
		"keyChange":  q.url("key-change"),
		// Anybody may ask, without a signature (RFC 9773, 4.1).
		"renewalInfo": q.url("renewal-info"),
		"meta":        meta,
	})
}

func (q *request) reply(status int, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	q.w.Header().Set("Content-Type", "application/json")
	q.w.WriteHeader(status)
	q.w.Write(append(b, '\n'))
	return nil
}

// verify reads the signed request and checks its nonce, address and
// signature (RFC 8555, 6.2 to 6.5). byKey allows, and byBoth allows as
// well, a signature with a key instead of an account.
func (q *request) verify(byKey, byBoth bool) error {
	ip := auth.ClientKey(q.h.opt.ClientIP(q.Request))
	if q.h.badSigs.Blocked(ip) {
		return rateLimited("too many refused requests, try again later", time.Minute)
	}
	if ct, _, err := mime.ParseMediaType(q.Header.Get("Content-Type")); err != nil || ct != "application/jose+json" {
		return fail(http.StatusUnsupportedMediaType, "malformed", "the content type must be application/jose+json")
	}
	b, err := io.ReadAll(http.MaxBytesReader(nil, q.Body, maxBody))
	if err != nil {
		return fail(http.StatusRequestEntityTooLarge, "malformed", "the request is too large")
	}
	j, err := acme.ParseJWS(b)
	if err != nil {
		return malformed("%v", err)
	}
	if !q.h.nonces.use(j.Nonce, q.h.now()) {
		return fail(http.StatusBadRequest, "badNonce", "the nonce is unknown, expired or used")
	}
	want := q.url(q.path)
	if q.URL.RawQuery != "" {
		want += "?" + q.URL.RawQuery
	}
	if j.URL != want {
		return unauthorized("the request is signed for %q, but was sent to %q", j.URL, want)
	}
	if j.JWK != nil {
		if !byKey && !byBoth {
			return malformed("the request must be signed by an account")
		}
		if q.key, err = acme.ParseJWK(j.JWK); err != nil {
			return signatureProblem(err)
		}
	} else {
		if byKey && !byBoth {
			return malformed("the request must be signed with a key")
		}
		id, ok := strings.CutPrefix(j.KID, q.url("acct")+"/")
		if ok {
			if q.account, err = q.acme().Account(q.Context(), q.c.ID, id); err != nil {
				return err
			}
		}
		if q.account == nil {
			q.h.badSigs.Fail(ip)
			return fail(http.StatusBadRequest, "accountDoesNotExist", "there is no account %q", j.KID)
		}
		if q.key, err = acme.ParseJWK([]byte(q.account.JWK)); err != nil {
			return err
		}
	}
	if err := j.Verify(q.key); err != nil {
		q.h.badSigs.Fail(ip)
		if errors.Is(err, acme.ErrSignature) {
			return unauthorized("%v", err)
		}
		return signatureProblem(err)
	}
	q.jws = j
	if q.account == nil {
		return nil
	}
	if q.account.Status != db.ACMEValid {
		return accountClosed(q.account)
	}
	if err := q.keyAllowed(q.key); err != nil {
		return err
	}
	if q.cfg.EAB && q.account.Binding == "" {
		return externalAccountRequired()
	}
	if now := q.h.now(); now.Sub(q.account.LastUsed) >= time.Minute {
		return q.store.DB.Write(q.Context(), func(tx *db.Tx) error { return tx.ACME().TouchAccount(q.Context(), q.account.ID, now) })
	}
	return nil
}

func accountClosed(a *db.ACMEAccount) *problem {
	if a.EABRevoked {
		return unauthorized("the binding key of the account was revoked")
	}
	if a.Status == db.ACMEDisabled {
		return unauthorized("the account is disabled")
	}
	return unauthorized("the account is deactivated")
}

// keyAllowed refuses an account key that is blocked.
func (q *request) keyAllowed(k *acme.JWK) error {
	var blocked *store.BlockedKeyError
	if err := q.store.RefuseBlocked(q.Context(), k.SPKI()); errors.As(err, &blocked) {
		return fail(http.StatusForbidden, "badPublicKey", "%v", err)
	} else if err != nil {
		return err
	}
	return nil
}

func externalAccountRequired() *problem {
	return fail(http.StatusForbidden, "externalAccountRequired",
		"this server requires an external account binding: register with a key ID and MAC key from its administrator")
}

func rateLimited(detail string, wait time.Duration) *problem {
	p := fail(http.StatusTooManyRequests, "rateLimited", "%s", detail)
	p.header = map[string]string{"Retry-After": seconds(wait)}
	return p
}

// payload decodes the signed payload into v; readOnly reports a
// POST-as-GET, whose payload is empty.
func (q *request) payload(v any) (readOnly bool, err error) {
	if len(q.jws.Payload) == 0 {
		return true, nil
	}
	if err := json.Unmarshal(q.jws.Payload, v); err != nil {
		return false, malformed("the payload is not the expected JSON object")
	}
	return false, nil
}
