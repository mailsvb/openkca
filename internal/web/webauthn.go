package web

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/mailsvb/openkca/internal/auth"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/session"
	"github.com/mailsvb/openkca/internal/store"
	"github.com/mailsvb/openkca/internal/vault"
)

// WebAuthnConfig configures security keys and passkeys; an empty RPID
// turns them off.
type WebAuthnConfig struct {
	RPID    string
	RPName  string
	Origins []string
	// KeepLocked has the server login open no database: a server passkey
	// then opens one only in the database's own login.
	KeepLocked bool
}

// ceremonyTTL is how long a started WebAuthn ceremony may take.
const ceremonyTTL = 2 * time.Minute

// conditionalTTL is how long a passkey login offered in the login field's
// autofill list may wait for the user (a variable for tests). The page
// starts a new one before it runs out.
var conditionalTTL = 10 * time.Minute

// credentialAlgorithms are the signature algorithms new security keys and
// passkeys may use, most preferred first: the post-quantum ML-DSA
// parameter sets, then EdDSA, ES256 and RS256 for every authenticator in
// use today.
func credentialAlgorithms() []protocol.CredentialParameter {
	return webauthn.CredentialParametersPQCRecommendedL3()
}

// credentialAlgorithm names the signature algorithm of a credential's
// public key, for the log ("ES256", "ML-DSA-44"), "" if unreadable.
func credentialAlgorithm(cred *webauthn.Credential) string {
	var k webauthncose.PublicKeyData
	if err := webauthncbor.Unmarshal(cred.PublicKey, &k); err != nil {
		return ""
	}
	return webauthncose.COSEAlgorithmIdentifier(k.Algorithm).String()
}

// prfSaltLen is the length of the salt a security key or passkey
// evaluates its PRF over.
const prfSaltLen = 32

// ceremony is a started WebAuthn ceremony: the library's session data and,
// for a registration, what is being added.
type ceremony struct {
	data    webauthn.SessionData
	expires time.Time
	client  string // who started it before signing in, "" afterwards
	user    string // whose security key is asked for at the login, "" for nobody's

	approve string // the action a confirmation approves

	// registration
	typ, label string
	prfSalt    []byte
	cred       *webauthn.Credential // created, waiting for its PRF output
	recovery   string               // the backup code whose session restores its access with it, "" when it is added
}

// ceremonies holds the started ceremonies by server session, purpose and
// database: one at a time each.
type ceremonies struct {
	mu sync.Mutex
	m  map[string]*ceremony
}

func ceremonyKey(serverID, purpose, dbName string) string {
	return serverID + "\x00" + purpose + "\x00" + dbName
}

func (c *ceremonies) put(key string, ce *ceremony) {
	c.putFor(key, ce, ceremonyTTL)
}

// putFor stores a ceremony that may take up to ttl.
func (c *ceremonies) putFor(key string, ce *ceremony, ttl time.Duration) {
	ce.expires = time.Now().Add(ttl)
	c.mu.Lock()
	if c.m == nil {
		c.m = map[string]*ceremony{}
	}
	c.m[key] = ce
	c.mu.Unlock()
}

// take removes and returns a ceremony that has not expired.
func (c *ceremonies) take(key string) *ceremony {
	c.mu.Lock()
	defer c.mu.Unlock()
	ce, ok := c.m[key]
	delete(c.m, key)
	if !ok || time.Now().After(ce.expires) {
		return nil
	}
	return ce
}

// Ceremonies started before anyone is signed in are limited, so that they
// cannot fill the memory: per client, whose oldest goes, and altogether,
// where any goes.
const (
	maxClientCeremonies    = 16
	maxAnonymousCeremonies = 4096
)

// putAnonymous stores a ceremony of a client that is not signed in.
func (c *ceremonies) putAnonymous(key string, ce *ceremony, ttl time.Duration, client string) {
	ce.client = client
	c.mu.Lock()
	n, own, anyone, oldest := 0, 0, "", ""
	for k, o := range c.m {
		if o.client == "" {
			continue
		}
		n++
		anyone = k // the map's order is random
		if o.client == client {
			own++
			if oldest == "" || o.expires.Before(c.m[oldest].expires) {
				oldest = k
			}
		}
	}
	switch {
	case own >= maxClientCeremonies:
		delete(c.m, oldest)
	case n >= maxAnonymousCeremonies:
		delete(c.m, anyone)
	}
	c.mu.Unlock()
	c.putFor(key, ce, ttl)
}

func (c *ceremonies) sweep() {
	c.mu.Lock()
	for k, ce := range c.m {
		if time.Now().After(ce.expires) {
			delete(c.m, k)
		}
	}
	c.mu.Unlock()
}

// dbUser presents one database's security keys and passkeys to the
// WebAuthn library: to it, the database is the account.
type dbUser struct {
	id      []byte
	name    string
	display string
	creds   []webauthn.Credential
}

func (u *dbUser) WebAuthnID() []byte                         { return u.id }
func (u *dbUser) WebAuthnName() string                       { return u.name }
func (u *dbUser) WebAuthnDisplayName() string                { return u.display }
func (u *dbUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }
func (u *dbUser) WebAuthnCredentialIDs() [][]byte            { return credentialIDs(u.creds) }

// credentialIDs lists the IDs of credentials, for the Signal API.
func credentialIDs(creds []webauthn.Credential) [][]byte {
	ids := make([][]byte, len(creds))
	for i := range creds {
		ids[i] = creds[i].ID
	}
	return ids
}

func credentialOf(m *db.UnlockMethod) webauthn.Credential {
	var tr []protocol.AuthenticatorTransport
	for _, t := range strings.Split(m.Transports, ",") {
		if t != "" {
			tr = append(tr, protocol.AuthenticatorTransport(t))
		}
	}
	return webauthn.Credential{
		ID:            m.CredentialID,
		PublicKey:     m.PublicKey,
		Transport:     tr,
		Flags:         webauthn.NewCredentialFlags(protocol.AuthenticatorFlags(m.Flags)),
		Authenticator: webauthn.Authenticator{AAGUID: m.AAGUID, SignCount: m.SignCount},
	}
}

// user builds the WebAuthn user of a database with its credentials: its
// security keys and passkeys, and those server passkeys of who is signed in
// that open it (they belong to that user's handle; see verifyServerSlot).
func (s *Server) user(r *http.Request, h *store.Handle, label string) (*dbUser, []db.UnlockMethod, error) {
	id, err := h.WebAuthnUser(r.Context())
	if err != nil {
		return nil, nil, err
	}
	ms, err := h.Methods(r.Context())
	if err != nil {
		return nil, nil, err
	}
	u := &dbUser{id: id, name: h.Name, display: label}
	var keys []db.UnlockMethod
	for i := range ms {
		if ms[i].WebAuthn() && (!ms[i].ServerPasskey() || s.ownServerPasskey(r, ms[i].CredentialID)) {
			u.creds = append(u.creds, credentialOf(&ms[i]))
			keys = append(keys, ms[i])
		}
	}
	return u, keys, nil
}

// jsonError answers a WebAuthn request with a translated message.
func (s *Server) jsonError(w http.ResponseWriter, r *http.Request, status int, key string) {
	s.writeJSON(w, status, map[string]string{"error": s.printer(r).T(key)})
}

func (s *Server) writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// readBody reads a WebAuthn response body (at most 64 KiB).
func readBody(r *http.Request) ([]byte, error) {
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(http.MaxBytesReader(nil, r.Body, 64<<10)); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// webauthnErrAttrs returns log attributes for a WebAuthn error. A
// protocol.Error prints only its short Details; the reason (DevInfo, e.g.
// the expected and the received origin) and its type are added here.
func webauthnErrAttrs(err error) []any {
	attrs := []any{"err", err}
	var pe *protocol.Error
	if errors.As(err, &pe) {
		if pe.Type != "" {
			attrs = append(attrs, "err_type", pe.Type)
		}
		if pe.DevInfo != "" {
			attrs = append(attrs, "err_info", pe.DevInfo)
		}
		if pe.Err != nil {
			attrs = append(attrs, "err_cause", pe.Err.Error())
		}
	}
	return attrs
}

// logAttrs joins log attributes.
func logAttrs(groups ...[]any) []any {
	var out []any
	for _, g := range groups {
		out = append(out, g...)
	}
	return out
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// signalJSON encodes a Signal API message for a page's data attribute, ""
// for none.
func signalJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil || string(b) == "null" {
		return ""
	}
	return string(b)
}

// prfResult returns the PRF output for the first salt from a ceremony's
// client extension results, nil if the authenticator gave none.
func prfResult(out protocol.AuthenticationExtensionsClientOutputs) []byte {
	if out.PRF == nil || out.PRF.Results == nil || len(out.PRF.Results.First) == 0 {
		return nil
	}
	return out.PRF.Results.First
}

// assertionOptions starts an assertion for u's credentials (keys), with
// each key's PRF salt.
func (s *Server) assertionOptions(u *dbUser, keys []db.UnlockMethod) (*protocol.CredentialAssertion, *webauthn.SessionData, error) {
	byCred := map[string]protocol.PRFValues{}
	for i := range keys {
		byCred[b64(keys[i].CredentialID)] = protocol.PRFValues{First: keys[i].PRFSalt}
	}
	return s.webauthn.BeginLogin(u, webauthn.WithUserVerification(protocol.VerificationRequired),
		webauthn.WithAssertionExtensions(webauthn.WithExtensionPRFByCredential(byCred, nil)))
}

// webauthnBegin starts an assertion with every security key and passkey of
// the database: purpose "login" opens it, "confirm" re-confirms an open
// session and approves the action in the field approve, if any.
func (s *Server) webauthnBegin(purpose string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.webauthn == nil {
			s.jsonError(w, r, http.StatusNotFound, "methods.error.webauthn_off")
			return
		}
		name := r.PathValue("name")
		var h *store.Handle
		action := ""
		if purpose == "login" {
			if s.dbLimit.Blocked(name) {
				s.jsonError(w, r, http.StatusTooManyRequests, "dblogin.error.ratelimit")
				return
			}
			hd, err := s.store.Acquire(r.Context(), name)
			if err != nil {
				s.jsonError(w, r, http.StatusNotFound, openErrorKey(err))
				return
			}
			defer hd.Release()
			h = hd
		} else {
			ds := dbSession(r)
			h, action = ds.Handle, r.PostFormValue("approve")
			if _, _, ok := s.describeAction(r, ds, action); action != "" && !ok {
				s.jsonError(w, r, http.StatusNotFound, "methods.error.approve")
				return
			}
		}
		u, keys, err := s.user(r, h, name)
		if err != nil {
			s.log.Error("webauthn begin", logAttrs([]any{"db", name, "purpose", purpose}, webauthnErrAttrs(err))...)
			s.jsonError(w, r, http.StatusInternalServerError, "methods.error.webauthn")
			return
		}
		if len(keys) == 0 {
			s.jsonError(w, r, http.StatusNotFound, "methods.error.nokeys")
			return
		}
		opts, data, err := s.assertionOptions(u, keys)
		if err != nil {
			s.log.Error("webauthn begin", logAttrs([]any{"db", name, "purpose", purpose}, webauthnErrAttrs(err))...)
			s.jsonError(w, r, http.StatusInternalServerError, "methods.error.webauthn")
			return
		}
		s.ceremonies.put(ceremonyKey(serverSession(r).ID, purpose, name), &ceremony{data: *data, approve: action})
		s.writeJSON(w, http.StatusOK, opts)
	}
}

// verifyAssertion checks an assertion against the database's keys and
// opens the DEK with the key's PRF output.
func (s *Server) verifyAssertion(r *http.Request, h *store.Handle, ce *ceremony) (*vault.Keyring, *db.UnlockMethod, error) {
	body, err := readBody(r)
	if err != nil {
		return nil, nil, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		return nil, nil, err
	}
	m, err := h.MethodByCredential(r.Context(), parsed.RawID)
	if err != nil {
		return nil, nil, err
	}
	u, _, err := s.user(r, h, h.Name)
	if err != nil {
		return nil, nil, err
	}
	var cred *webauthn.Credential
	if m.ServerPasskey() {
		cred, err = s.verifyServerSlot(r, u, ce, parsed)
	} else {
		cred, err = s.webauthn.ValidateLogin(u, ce.data, parsed)
	}
	if err != nil {
		return nil, nil, err
	}
	if cred.Authenticator.CloneWarning {
		s.log.Warn("security key signature counter went backwards: the key may be cloned", "db", h.Name, "method", m.Label)
		h.AuditFailure(r.Context(), "method.clone_warning", 0, m.Label)
	}
	prf := prfResult(parsed.ClientExtensionResults)
	if prf == nil {
		return nil, nil, errNoPRF
	}
	defer clear(prf)
	kr, err := h.UnlockSecret(r.Context(), m, prf, cred.Authenticator.SignCount)
	if err != nil {
		return nil, nil, err
	}
	return kr, m, nil
}

var errNoPRF = errors.New("the authenticator returned no PRF output")

// webauthnLoginFinish opens a database session with a security key or
// passkey.
func (s *Server) webauthnLoginFinish(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	ce := s.ceremonies.take(ceremonyKey(serverSession(r).ID, "login", name))
	if ce == nil || s.webauthn == nil {
		s.jsonError(w, r, http.StatusBadRequest, "methods.error.expired")
		return
	}
	if !s.dbLimit.Take(name) {
		s.jsonError(w, r, http.StatusTooManyRequests, "dblogin.error.ratelimit")
		return
	}
	h, err := s.store.Acquire(r.Context(), name)
	if err != nil {
		s.dbLimit.Forgive(name)
		s.jsonError(w, r, http.StatusNotFound, openErrorKey(err))
		return
	}
	kr, m, err := s.verifyAssertion(r, h, ce)
	if err != nil {
		s.log.Warn("database login with a security key or passkey failed", logAttrs([]any{"db", name, "ip", clientIP(r)}, webauthnErrAttrs(err))...)
		h.AuditFailure(r.Context(), "database.unlock_failed", 0, "security key or passkey")
		h.Release()
		key := "methods.error.assertion"
		if errors.Is(err, errNoPRF) {
			key = "methods.error.noprf"
		}
		s.jsonError(w, r, http.StatusUnauthorized, key)
		return
	}
	s.dbLimit.Reset(name)
	if !s.openSession(r, name, h, kr, m) {
		s.jsonError(w, r, http.StatusInternalServerError, "dblogin.error.audit")
		return
	}
	next := safeNext(r.URL.Query().Get("next"), dbPath(name))
	s.writeJSON(w, http.StatusOK, map[string]string{"redirect": cmp.Or(next, dbPath(name))})
}

// openSession starts a database session after a successful login: it owns
// h and kr from here on. It returns false when the login cannot be
// recorded in the audit log: then the database stays closed.
func (s *Server) openSession(r *http.Request, name string, h *store.Handle, kr *vault.Keyring, m *db.UnlockMethod) bool {
	return s.openSessionFor(r, serverSession(r), name, h, kr, m)
}

// openSessionFor is openSession for the server session ss: the
// server passkey login opens databases while it starts that session.
func (s *Server) openSessionFor(r *http.Request, ss *auth.ServerSession, name string, h *store.Handle, kr *vault.Keyring, m *db.UnlockMethod) bool {
	detail := ""
	if m != nil {
		detail = fmt.Sprintf("%s %q", m.Type, m.Label)
	}
	if err := h.Audit(r.Context(), "database.unlock", 0, detail); err != nil {
		kr.Wipe()
		h.Release()
		return false
	}
	var ds *session.Session
	if m != nil && m.Type == vault.SlotBackupCode && !h.ReadOnly { // where a new password would not last
		ds = s.dbs.CreateRestoring(ss.ID, name, h, kr, m.UUID)
	} else {
		ds = s.dbs.Create(ss.ID, name, h, kr, nil)
	}
	ds.SetUser(s.actor(ss), clientIP(r))
	if m != nil {
		ds.SetMethod(m.UUID)
		ds.SetCredential(m.CredentialID)
	}
	ds.Confirm()
	s.log.Info("database opened", "db", name, "ip", clientIP(r), "method", detail)
	return true
}

// webauthnConfirmFinish re-confirms an open session with a security key or
// passkey.
func (s *Server) webauthnConfirmFinish(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	ce := s.ceremonies.take(ceremonyKey(serverSession(r).ID, "confirm", ds.DBName))
	if ce == nil || s.webauthn == nil {
		s.jsonError(w, r, http.StatusBadRequest, "methods.error.expired")
		return
	}
	if !s.keyLimit.Take(ds.ID) {
		s.jsonError(w, r, http.StatusTooManyRequests, "keycheck.ratelimit")
		return
	}
	kr, m, err := s.verifyAssertion(r, ds.Handle, ce)
	if err != nil {
		ds.Handle.AuditFailure(r.Context(), "database.unlock_failed", 0, "confirmation with a security key or passkey")
		s.log.Warn("re-confirmation with a security key or passkey failed", logAttrs([]any{"db", ds.DBName, "ip", clientIP(r)}, webauthnErrAttrs(err))...)
		s.jsonError(w, r, http.StatusUnauthorized, "methods.error.assertion")
		return
	}
	kr.Wipe()
	s.keyLimit.Reset(ds.ID)
	token, err := s.proved(r, ds, m, ce.approve)
	if err != nil {
		s.jsonError(w, r, http.StatusConflict, "methods.error.approve")
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]string{"redirect": dbPath(ds.DBName) + "methods", "approval": token})
}

// registerBegin starts adding a security key or passkey. It needs an
// approval, which holds for the ceremony it starts. A session that restores
// access (restore.go) needs none: its user has nothing left to prove. The
// key then replaces the others, so their number does not matter, and the
// authenticator of one of them may be used again.
func (s *Server) registerBegin(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	if s.webauthn == nil {
		s.jsonError(w, r, http.StatusNotFound, "methods.error.webauthn_off")
		return
	}
	typ, label := r.PostFormValue("type"), strings.TrimSpace(r.PostFormValue("label"))
	if typ != vault.SlotSecurityKey && typ != vault.SlotPasskey {
		s.jsonError(w, r, http.StatusBadRequest, "methods.error.type")
		return
	}
	if label == "" || len([]rune(label)) > store.MaxLabelLength {
		s.jsonError(w, r, http.StatusBadRequest, "methods.error.label")
		return
	}
	u, keys, err := s.user(r, ds.Handle, s.header(r, ds).Label)
	if err != nil {
		s.log.Error("webauthn register", logAttrs([]any{"db", ds.DBName}, webauthnErrAttrs(err))...)
		s.jsonError(w, r, http.StatusInternalServerError, "methods.error.webauthn")
		return
	}
	recovery := ds.Recovery()
	if recovery != "" {
		keys = nil
	}
	if len(keys) >= store.MaxWebAuthn {
		s.jsonError(w, r, http.StatusConflict, "methods.error.toomany")
		return
	}
	// Not the server passkeys: the password manager that holds one would
	// refuse to make a passkey for the database.
	exclude := make([]protocol.CredentialDescriptor, 0, len(keys))
	for i := range keys {
		if !keys[i].ServerPasskey() {
			c := credentialOf(&keys[i])
			exclude = append(exclude, c.Descriptor())
		}
	}
	if recovery == "" && !s.mayAdd(w, r, actAddKey) {
		return
	}
	salt := make([]byte, prfSaltLen)
	rand.Read(salt)
	opts := []webauthn.RegistrationOption{
		webauthn.WithExclusions(exclude),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation),
		webauthn.WithCredentialParameters(credentialAlgorithms()),
		webauthn.WithExtensions(webauthn.WithExtensionPRF(protocol.PRFValues{First: salt})),
	}
	if typ == vault.SlotPasskey {
		opts = append(opts,
			webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
				ResidentKey: protocol.ResidentKeyRequirementRequired, RequireResidentKey: protocol.ResidentKeyRequired(),
				UserVerification: protocol.VerificationRequired}),
			webauthn.WithPublicKeyCredentialHints([]protocol.PublicKeyCredentialHints{
				protocol.PublicKeyCredentialHintClientDevice, protocol.PublicKeyCredentialHintHybrid}))
	} else {
		opts = append(opts,
			webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
				ResidentKey: protocol.ResidentKeyRequirementDiscouraged, RequireResidentKey: protocol.ResidentKeyNotRequired(),
				UserVerification: protocol.VerificationRequired}),
			webauthn.WithPublicKeyCredentialHints([]protocol.PublicKeyCredentialHints{protocol.PublicKeyCredentialHintSecurityKey}))
	}
	creation, data, err := s.webauthn.BeginRegistration(u, opts...)
	if err != nil {
		s.log.Error("webauthn register", logAttrs([]any{"db", ds.DBName}, webauthnErrAttrs(err))...)
		s.jsonError(w, r, http.StatusInternalServerError, "methods.error.webauthn")
		return
	}
	s.ceremonies.put(ceremonyKey(serverSession(r).ID, "register", ds.DBName),
		&ceremony{data: *data, typ: typ, label: label, prfSalt: salt, recovery: recovery})
	s.writeJSON(w, http.StatusOK, creation)
}

// registerFinish verifies the new credential. When the authenticator
// already evaluated the PRF, the method is stored; otherwise the browser
// gets assertion options for the new credential (a second touch), answered
// at registerPRF.
func (s *Server) registerFinish(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	key := ceremonyKey(serverSession(r).ID, "register", ds.DBName)
	ce := s.ceremonies.take(key)
	if ce == nil || s.webauthn == nil || ce.cred != nil || ce.recovery != ds.Recovery() {
		s.jsonError(w, r, http.StatusBadRequest, "methods.error.expired")
		return
	}
	body, err := readBody(r)
	if err != nil {
		s.jsonError(w, r, http.StatusBadRequest, "methods.error.webauthn")
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(body)
	if err != nil {
		s.log.Warn("webauthn registration response", logAttrs([]any{"db", ds.DBName, "ip", clientIP(r)}, webauthnErrAttrs(err))...)
		s.jsonError(w, r, http.StatusBadRequest, "methods.error.webauthn")
		return
	}
	u, _, err := s.user(r, ds.Handle, s.header(r, ds).Label)
	if err != nil {
		s.jsonError(w, r, http.StatusInternalServerError, "methods.error.webauthn")
		return
	}
	cred, err := s.webauthn.CreateCredential(u, ce.data, parsed)
	if err != nil {
		s.log.Warn("webauthn registration failed", logAttrs([]any{"db", ds.DBName, "ip", clientIP(r)}, webauthnErrAttrs(err))...)
		s.jsonError(w, r, http.StatusBadRequest, "methods.error.webauthn")
		return
	}
	out := parsed.ClientExtensionResults.PRF
	if out == nil || out.Enabled == nil || !*out.Enabled {
		s.jsonError(w, r, http.StatusUnprocessableEntity, "methods.error.noprf")
		return
	}
	if prf := prfResult(parsed.ClientExtensionResults); prf != nil {
		defer clear(prf)
		s.storeKey(w, r, ds, ce, cred, prf, cred.Authenticator.SignCount)
		return
	}
	// A second touch: evaluate the PRF of the new credential.
	m := methodOf(ce, cred)
	opts, data, err := s.assertionOptions(&dbUser{id: u.id, name: u.name, display: u.display,
		creds: []webauthn.Credential{*cred}}, []db.UnlockMethod{m})
	if err != nil {
		s.jsonError(w, r, http.StatusInternalServerError, "methods.error.webauthn")
		return
	}
	ce.data, ce.cred = *data, cred
	s.ceremonies.put(key, ce)
	s.writeJSON(w, http.StatusOK, map[string]any{"assert": opts})
}

// registerPRF takes the second touch of a registration and stores the
// method.
func (s *Server) registerPRF(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	ce := s.ceremonies.take(ceremonyKey(serverSession(r).ID, "register", ds.DBName))
	if ce == nil || s.webauthn == nil || ce.cred == nil || ce.recovery != ds.Recovery() {
		s.jsonError(w, r, http.StatusBadRequest, "methods.error.expired")
		return
	}
	body, err := readBody(r)
	if err != nil {
		s.jsonError(w, r, http.StatusBadRequest, "methods.error.webauthn")
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil || !bytes.Equal(parsed.RawID, ce.cred.ID) {
		s.jsonError(w, r, http.StatusBadRequest, "methods.error.webauthn")
		return
	}
	u, _, err := s.user(r, ds.Handle, s.header(r, ds).Label)
	if err != nil {
		s.jsonError(w, r, http.StatusInternalServerError, "methods.error.webauthn")
		return
	}
	u.creds = []webauthn.Credential{*ce.cred}
	cred, err := s.webauthn.ValidateLogin(u, ce.data, parsed)
	if err != nil {
		s.log.Warn("webauthn registration assertion failed", logAttrs([]any{"db", ds.DBName, "ip", clientIP(r)}, webauthnErrAttrs(err))...)
		s.jsonError(w, r, http.StatusBadRequest, "methods.error.assertion")
		return
	}
	prf := prfResult(parsed.ClientExtensionResults)
	if prf == nil {
		s.jsonError(w, r, http.StatusUnprocessableEntity, "methods.error.noprf")
		return
	}
	defer clear(prf)
	s.storeKey(w, r, ds, ce, ce.cred, prf, cred.Authenticator.SignCount)
}

// methodOf turns a verified credential into an unlock method row.
func methodOf(ce *ceremony, cred *webauthn.Credential) db.UnlockMethod {
	var tr []string
	for _, t := range cred.Transport {
		tr = append(tr, string(t))
	}
	return db.UnlockMethod{Type: ce.typ, Label: ce.label, CredentialID: cred.ID, PublicKey: cred.PublicKey,
		SignCount: cred.Authenticator.SignCount, PRFSalt: ce.prfSalt, Transports: strings.Join(tr, ","),
		AAGUID: cred.Authenticator.AAGUID, Flags: byte(cred.Flags.ProtocolValue())}
}

func (s *Server) storeKey(w http.ResponseWriter, r *http.Request, ds *session.Session, ce *ceremony, cred *webauthn.Credential, prf []byte, signCount uint32) {
	m := methodOf(ce, cred)
	m.SignCount = signCount
	if ce.recovery != "" {
		s.restoreWithKey(w, r, ds, ce.recovery, m, prf)
		return
	}
	if _, err := ds.Handle.AddWebAuthn(r.Context(), ds.Keyring(), m, prf); err != nil {
		key := "methods.error.webauthn"
		switch {
		case errors.Is(err, store.ErrTooManyMethods):
			key = "methods.error.toomany"
		case errors.Is(err, store.ErrBadLabel):
			key = "methods.error.label"
		}
		s.log.Warn("storing a security key or passkey failed", "db", ds.DBName, "err", err)
		s.jsonError(w, r, http.StatusUnprocessableEntity, key)
		return
	}
	s.log.Info("unlock method added", "db", ds.DBName, "type", m.Type, "ip", clientIP(r))
	s.writeJSON(w, http.StatusOK, map[string]string{"redirect": dbPath(ds.DBName) + "methods?notice=added"})
}

// isWrongSecret reports whether err means a wrong password or code.
func isWrongSecret(err error) bool { return errors.Is(err, pki.ErrWrongPassword) }
