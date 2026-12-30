package web

import (
	"bytes"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/mailsvb/openkca/internal/audit"
	"github.com/mailsvb/openkca/internal/auth"
	"github.com/mailsvb/openkca/internal/session"
	"github.com/mailsvb/openkca/internal/store"
)

// preCookie names the browser during a login with a passkey or security
// key, before it has a server session; it only finds the started ceremony
// again.
const preCookie = "okca_pre"

const preCookiePath = "/login/"

// serverUser presents a user to the WebAuthn library, with every passkey
// and security key they registered.
type serverUser struct {
	id    []byte
	name  string
	creds []webauthn.Credential
}

func (u *serverUser) WebAuthnID() []byte                         { return u.id }
func (u *serverUser) WebAuthnName() string                       { return u.name }
func (u *serverUser) WebAuthnDisplayName() string                { return u.name }
func (u *serverUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }
func (u *serverUser) WebAuthnCredentialIDs() [][]byte            { return credentialIDs(u.creds) }

func passkeyCredential(k *auth.Passkey) webauthn.Credential {
	var tr []protocol.AuthenticatorTransport
	for _, t := range k.Transports {
		tr = append(tr, protocol.AuthenticatorTransport(t))
	}
	return webauthn.Credential{
		ID:            k.CredentialID,
		PublicKey:     k.PublicKey,
		Transport:     tr,
		Flags:         webauthn.NewCredentialFlags(protocol.AuthenticatorFlags(k.Flags)),
		Authenticator: webauthn.Authenticator{AAGUID: k.AAGUID, SignCount: k.SignCount},
	}
}

func (s *Server) serverUser(owner auth.User) *serverUser {
	u := &serverUser{id: owner.Handle, name: owner.Username}
	for i := range owner.Keys {
		u.creds = append(u.creds, passkeyCredential(&owner.Keys[i]))
	}
	return u
}

// passkeyLogin reports whether the login page offers passkeys: somebody
// has one.
func (s *Server) passkeyLogin() bool {
	n, _ := s.passkeys.Total()
	return s.webauthn != nil && n > 0
}

// keyLogin reports the same for security keys, codeLogin for backup codes.
func (s *Server) keyLogin() bool {
	_, n := s.passkeys.Total()
	return s.webauthn != nil && n > 0
}

func (s *Server) codeLogin() bool {
	return slices.ContainsFunc(s.users.List(), func(u auth.User) bool { return u.BackupCode != nil })
}

// hasPasskey reports whether who is signed in has a passkey or security
// key.
func (s *Server) hasPasskey(r *http.Request) bool {
	return s.webauthn != nil && s.passkeys.Count(serverSession(r).User) > 0
}

// passkeyLoginBegin starts a passkey login: a discoverable assertion, so
// that the browser offers every passkey it has for this server. With
// ?mediation=conditional the browser lists the passkeys in the login
// field's autofill list instead of opening a dialog; that request waits
// for the user, so it may take longer.
func (s *Server) passkeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !s.passkeyLogin() {
		s.log.Info("server passkey login refused: no passkey is registered or webauthn is off", "ip", ip)
		s.jsonError(w, r, http.StatusNotFound, "passkeys.error.none")
		return
	}
	if s.srvLimit.Blocked(clientKey(r)) {
		s.log.Info("server passkey login refused: rate limit", "ip", ip)
		s.jsonError(w, r, http.StatusTooManyRequests, "login.error.ratelimit")
		return
	}
	conditional := r.URL.Query().Get("mediation") == "conditional"
	if !conditional {
		// Not for the autofill list: every view of the login page asks
		// for one, and the button reports a wrong origin in time.
		s.checkOrigin(r, "login")
	}
	mediation, ttl := protocol.MediationDefault, ceremonyTTL
	if conditional {
		mediation, ttl = protocol.MediationConditional, conditionalTTL
	}
	lopts := []webauthn.LoginOption{webauthn.WithUserVerification(protocol.VerificationRequired)}
	if !s.cfg.WebAuthn.KeepLocked {
		// The PRF output for the server's salt opens the databases that a
		// server passkey opens (openWithServerPasskey).
		lopts = append(lopts, webauthn.WithAssertionExtensions(webauthn.WithExtensionPRF(protocol.PRFValues{First: s.passkeys.PRFSalt()})))
	}
	opts, data, err := s.webauthn.BeginDiscoverableMediatedLogin(mediation, lopts...)
	if err != nil {
		s.log.Error("server passkey login begin", logAttrs([]any{"ip", ip}, webauthnErrAttrs(err))...)
		s.jsonError(w, r, http.StatusInternalServerError, "passkeys.error.webauthn")
		return
	}
	pre := auth.NewID()
	s.ceremonies.putAnonymous(ceremonyKey(pre, "server-login", ""), &ceremony{data: *data}, ttl, clientKey(r))
	s.setCookie(w, r, preCookie, pre, preCookiePath, int(ttl.Seconds()))
	attrs := []any{"ip", ip, "origin", r.Header.Get("Origin"), "rp_id", s.cfg.WebAuthn.RPID,
		"autofill", conditional}
	if conditional {
		// Every view of the login page starts one.
		s.log.Debug("server passkey login started", attrs...)
	} else {
		s.log.Info("server passkey login started", attrs...)
	}
	s.writeJSON(w, http.StatusOK, opts)
}

// passkeyLoginFinish checks the assertion and starts a server session.
func (s *Server) passkeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	var ce *ceremony
	if c, err := r.Cookie(preCookie); err == nil {
		ce = s.ceremonies.take(ceremonyKey(c.Value, "server-login", ""))
	}
	s.setCookie(w, r, preCookie, "", preCookiePath, -1)
	// JSON only: a cross-site form cannot send it without a preflight.
	var reason string
	switch {
	case ce == nil:
		reason = "no pending ceremony (expired, already used or no cookie)"
	case !s.passkeyLogin():
		reason = "no passkey is registered or webauthn is off"
	case !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json"):
		reason = "request is not JSON"
	}
	if reason != "" {
		s.log.Info("server passkey login refused: "+reason, "ip", ip)
		s.jsonError(w, r, http.StatusBadRequest, "methods.error.expired")
		return
	}
	if !s.srvLimit.Take(clientKey(r)) {
		s.log.Info("server passkey login refused: rate limit", "ip", ip)
		s.jsonError(w, r, http.StatusTooManyRequests, "login.error.ratelimit")
		return
	}
	parsed, cred, err := s.verifyServerPasskey(r, ce)
	if err != nil {
		s.log.Warn("server login with a passkey failed", logAttrs([]any{"ip", ip}, webauthnErrAttrs(err))...)
		s.auditServerFailure(r, "server.login_failed", "passkey")
		s.passkeyRefused(w, r, parsed, "passkeys.error.assertion")
		return
	}
	k, ok := s.passkeys.ByCredential(cred.ID)
	if !ok {
		// Removed between the check and now.
		s.log.Info("server passkey login refused: the passkey was removed meanwhile", "ip", ip)
		s.passkeyRefused(w, r, parsed, "passkeys.error.assertion")
		return
	}
	s.signInWithKey(w, r, k, cred, parsed)
}

// signInWithKey starts a server session for whose passkey or security key k
// is, whose assertion is verified, and opens the databases that open with it.
func (s *Server) signInWithKey(w http.ResponseWriter, r *http.Request, k auth.Passkey, cred *webauthn.Credential, parsed *protocol.ParsedCredentialAssertionData) {
	ip, method := clientIP(r), "passkey"
	if k.SecurityKey() {
		method = "security key"
	}
	s.passkeyUsed(r, &k, cred)
	s.srvLimit.Forgive(clientKey(r)) // it was no guess
	u, ok := s.users.ByID(k.User)
	if !ok || u.Disabled {
		s.log.Warn("server login with a "+method+" failed", "reason", "the user is deactivated", "username", u.Username, "ip", ip)
		s.auditServerFailure(r, "server.login_failed", method+": "+u.Username+" is deactivated")
		s.jsonError(w, r, http.StatusForbidden, "login.error.disabled")
		return
	}
	ss := s.startServerSession(w, r, u, method, &k)
	if ss == nil {
		s.jsonError(w, r, http.StatusInternalServerError, "login.error.audit")
		return
	}
	r = r.WithContext(audit.WithActor(audit.WithClient(r.Context(), ip), s.actor(ss)))
	redirect := "/"
	prf := prfResult(parsed.ClientExtensionResults)
	switch {
	case s.cfg.WebAuthn.KeepLocked:
		clear(prf)
	case prf != nil:
		opened := s.openWithServerPasskey(r, ss, &k, prf)
		clear(prf)
		if len(opened) == 1 {
			redirect = dbPath(opened[0])
		}
	default:
		s.log.Debug("server passkey login: no PRF output; no database is opened with it", "passkey", k.Label, "ip", ip)
	}
	if next := safeNext(r.URL.Query().Get("next"), "/"); next != "" {
		redirect = next
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"redirect": redirect, "signal": s.serverSignal(u)})
}

// passkeyUsed records the use of a passkey, whose assertion cred is
// verified, and warns when it may be a copy.
func (s *Server) passkeyUsed(r *http.Request, k *auth.Passkey, cred *webauthn.Credential) {
	if cred.Authenticator.CloneWarning {
		s.log.Warn("passkey signature counter went backwards: it may be cloned", "label", k.Label, "ip", clientIP(r))
		s.auditServerFailure(r, "server.passkey_clone_warning", k.Label)
	}
	if err := s.passkeys.Used(*k, cred.Authenticator.SignCount); err != nil {
		s.log.Error("saving the server passkeys", "err", err)
	}
}

// keyLoginBegin starts a login with a security key, which needs the
// username: unlike a passkey it does not say whose it is. The browser gets
// the IDs of the user's security keys, or made-up ones that look alike when
// there is no such user or they have none (auth.PasskeyStore.LoginKeys).
func (s *Server) keyLoginBegin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !s.keyLogin() {
		s.jsonError(w, r, http.StatusNotFound, "logins.error.nokey")
		return
	}
	if s.srvLimit.Blocked(clientKey(r)) {
		s.log.Info("server login with a security key refused: rate limit", "ip", ip)
		s.jsonError(w, r, http.StatusTooManyRequests, "login.error.ratelimit")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxLoginForm)
	name := r.PostFormValue("username")
	if strings.TrimSpace(name) == "" || len(name) > 4*auth.MaxUsername {
		s.jsonError(w, r, http.StatusBadRequest, "logins.error.username")
		return
	}
	s.checkOrigin(r, "login")
	ids, owner, _ := s.passkeys.LoginKeys(name)
	// Nothing in the answer may differ between the two: no transports, and
	// the user handle is not in it.
	u := &serverUser{id: owner.Handle, name: name}
	if u.id == nil {
		u.id = make([]byte, 16)
	}
	for _, id := range ids {
		u.creds = append(u.creds, webauthn.Credential{ID: id})
	}
	lopts := []webauthn.LoginOption{webauthn.WithUserVerification(protocol.VerificationRequired)}
	if !s.cfg.WebAuthn.KeepLocked {
		lopts = append(lopts, webauthn.WithAssertionExtensions(webauthn.WithExtensionPRF(protocol.PRFValues{First: s.passkeys.PRFSalt()})))
	}
	opts, data, err := s.webauthn.BeginLogin(u, lopts...)
	if err != nil {
		s.log.Error("server login with a security key: begin", logAttrs([]any{"ip", ip}, webauthnErrAttrs(err))...)
		s.jsonError(w, r, http.StatusInternalServerError, "methods.error.webauthn")
		return
	}
	pre := auth.NewID()
	s.ceremonies.putAnonymous(ceremonyKey(pre, "server-key", ""), &ceremony{data: *data, user: owner.ID}, ceremonyTTL, clientKey(r))
	s.setCookie(w, r, preCookie, pre, preCookiePath, int(ceremonyTTL.Seconds()))
	s.log.Info("server login with a security key started", "ip", ip, "origin", r.Header.Get("Origin"))
	s.writeJSON(w, http.StatusOK, opts)
}

// keyLoginFinish checks the assertion of a security key and starts a
// server session.
func (s *Server) keyLoginFinish(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	var ce *ceremony
	if c, err := r.Cookie(preCookie); err == nil {
		ce = s.ceremonies.take(ceremonyKey(c.Value, "server-key", ""))
	}
	s.setCookie(w, r, preCookie, "", preCookiePath, -1)
	if ce == nil || !s.keyLogin() || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		s.jsonError(w, r, http.StatusBadRequest, "methods.error.expired")
		return
	}
	if !s.srvLimit.Take(clientKey(r)) {
		s.jsonError(w, r, http.StatusTooManyRequests, "login.error.ratelimit")
		return
	}
	k, cred, parsed, err := s.verifySecurityKey(r, ce)
	if err != nil {
		s.log.Warn("server login with a security key failed", logAttrs([]any{"ip", ip}, webauthnErrAttrs(err))...)
		s.auditServerFailure(r, "server.login_failed", "security key")
		s.jsonError(w, r, http.StatusUnauthorized, "methods.error.assertion")
		return
	}
	s.signInWithKey(w, r, k, cred, parsed)
}

// verifySecurityKey checks an assertion with one of the security keys of the
// user whose name began the ceremony.
func (s *Server) verifySecurityKey(r *http.Request, ce *ceremony) (k auth.Passkey, cred *webauthn.Credential, parsed *protocol.ParsedCredentialAssertionData, err error) {
	body, err := readBody(r)
	if err != nil {
		return k, nil, nil, err
	}
	if parsed, err = protocol.ParseCredentialRequestResponseBytes(body); err != nil {
		return k, nil, nil, err
	}
	owner, ok := s.users.ByID(ce.user)
	if !ok {
		return k, nil, nil, errors.New("there is no such user, or they have no security key")
	}
	if cred, err = s.webauthn.ValidateLogin(s.serverUser(owner), ce.data, parsed); err != nil {
		return k, nil, nil, err
	}
	if k, ok = s.passkeys.ByCredential(cred.ID); !ok || k.User != owner.ID || !k.SecurityKey() {
		return k, nil, nil, errors.New("not a security key of this user")
	}
	return k, cred, parsed, nil
}

// openWithServerPasskey opens, for the server session ss, every
// database that opens with the server passkey k: prf, the passkey's PRF
// output for the server's salt, unwraps their server passkey method. The
// assertion is verified; a database that does not open is logged and left
// locked. It returns the names of the databases it opened.
func (s *Server) openWithServerPasskey(r *http.Request, ss *auth.ServerSession, k *auth.Passkey, prf []byte) []string {
	ip := clientIP(r)
	infos, err := s.store.Scan(r.Context())
	if err != nil {
		s.log.Error("server passkey login: listing the databases failed", "err", err)
		return nil
	}
	salt := s.passkeys.PRFSalt()
	var opened []string
	for _, info := range infos {
		if info.Status != store.Supported || info.XCA || !info.HasServerPasskey() {
			continue
		}
		name := info.Name
		if s.dbLimit.Blocked(name) {
			s.log.Info("server passkey login: database not opened: rate limit", "db", name, "ip", ip)
			continue
		}
		h, err := s.store.Acquire(r.Context(), name)
		if err != nil {
			s.log.Warn("server passkey login: database not opened", "db", name, "ip", ip, "err", err)
			continue
		}
		m, ok := h.ServerPasskeyMethod(r.Context(), k.CredentialID)
		if !ok {
			h.Release()
			continue
		}
		if !bytes.Equal(m.PRFSalt, salt) {
			s.log.Warn("server passkey login: database not opened: its server passkey method was made for another salt in server-users.json",
				"db", name, "passkey", k.Label, "ip", ip)
			h.Release()
			continue
		}
		kr, err := h.UnlockSecret(r.Context(), m, prf, m.SignCount)
		if err != nil {
			s.log.Warn("server passkey login: database not opened", "db", name, "passkey", k.Label, "ip", ip, "err", err)
			h.AuditFailure(r.Context(), "database.unlock_failed", 0, "server passkey")
			h.Release()
			continue
		}
		if s.openSessionFor(r, ss, name, h, kr, m) {
			opened = append(opened, name)
		}
	}
	if len(opened) > 0 {
		s.log.Info("databases opened with the server passkey", "passkey", k.Label, "databases", len(opened), "ip", ip)
	}
	return opened
}

// serverSignal is what the browser passes to the Signal API's
// signalAllAcceptedCredentials: every passkey of the user, so that the password manager drops the ones removed here.
func (s *Server) serverSignal(u auth.User) *protocol.SignalAllAcceptedCredentials {
	return protocol.NewSignalAllAcceptedCredentials(s.cfg.WebAuthn.RPID, s.serverUser(u))
}

// unknownSignal is what the browser passes to the Signal API's
// signalUnknownCredential, or nil. Only a passkey made for a user of the
// server login (its user handle) that is not registered any more is unknown: a
// database's passkeys share the rp_id and come with another user handle,
// and the password manager would delete them, the only way into that
// database.
func (s *Server) unknownSignal(parsed *protocol.ParsedCredentialAssertionData) *protocol.SignalUnknownCredential {
	if parsed == nil || len(parsed.RawID) == 0 || !s.passkeys.KnownHandle(parsed.Response.UserHandle) {
		return nil
	}
	if _, ok := s.passkeys.ByCredential(parsed.RawID); ok {
		return nil
	}
	return &protocol.SignalUnknownCredential{CredentialID: parsed.RawID, RPID: s.cfg.WebAuthn.RPID}
}

// passkeyRefused answers a failed passkey login, telling the browser when
// the passkey it used is no longer registered.
func (s *Server) passkeyRefused(w http.ResponseWriter, r *http.Request, parsed *protocol.ParsedCredentialAssertionData, key string) {
	out := map[string]any{"error": s.printer(r).T(key)}
	if u := s.unknownSignal(parsed); u != nil {
		out["unknown"] = u
		s.log.Info("server passkey login: the passkey is not registered (any more); the browser is told to forget it",
			"credential", b64(parsed.RawID), "ip", clientIP(r))
	}
	s.writeJSON(w, http.StatusUnauthorized, out)
}

// verifyServerPasskey checks an assertion against the users'
// passkeys. It returns the parsed response whenever it could be read.
func (s *Server) verifyServerPasskey(r *http.Request, ce *ceremony) (*protocol.ParsedCredentialAssertionData, *webauthn.Credential, error) {
	body, err := readBody(r)
	if err != nil {
		return nil, nil, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		return nil, nil, err
	}
	s.log.Info("server passkey login: assertion received", "ip", clientIP(r),
		"credential", b64(parsed.RawID), "user_verified", parsed.Response.AuthenticatorData.Flags.HasUserVerified())
	// The credential says whose it is; the user handle must agree.
	_, cred, err := s.webauthn.ValidatePasskeyLogin(func(rawID, userHandle []byte) (webauthn.User, error) {
		k, ok := s.passkeys.ByCredential(rawID)
		if !ok {
			return nil, errors.New("unknown passkey")
		}
		owner, ok := s.users.ByID(k.User)
		if !ok {
			return nil, errors.New("the passkey's user was removed")
		}
		u := s.serverUser(owner)
		if subtle.ConstantTimeCompare(userHandle, u.id) != 1 {
			return nil, errors.New("wrong user handle")
		}
		return u, nil
	}, ce.data, parsed)
	return parsed, cred, err
}

// checkLogin checks a username and password and returns whose they are.
// Which of them was wrong is only in the log and the audit log; a name that
// does not exist is in neither, as it may be a password in the wrong field.
// Only who knows the password learns that the user is deactivated.
func (s *Server) checkLogin(r *http.Request, username string, pw []byte) (auth.User, string, int) {
	var u auth.User
	reason := ""
	key, status := s.limitedCheck(r, "login.error.credentials", func() bool {
		var nameOK, passwordOK bool
		u, nameOK, passwordOK = s.users.Check(username, pw)
		switch {
		case !nameOK:
			reason = "unknown username"
		case !passwordOK:
			reason = "wrong password for " + u.Username
		case u.Disabled:
			reason = u.Username + " is deactivated"
		}
		return passwordOK
	})
	if key == "" && u.Disabled {
		key, status = "login.error.disabled", http.StatusForbidden
	}
	if reason != "" {
		s.log.Warn("server login failed", "reason", reason, "ip", clientIP(r))
		s.auditServerFailure(r, "server.login_failed", "password: "+reason)
	}
	return u, key, status
}

// checkPassword checks the password of who is signed in again.
func (s *Server) checkPassword(r *http.Request, pw []byte) (string, int) {
	return s.limitedCheck(r, "login.error.password", func() bool {
		return auth.CheckPassword(s.currentUser(r).PasswordHash, pw)
	})
}

// limitedCheck runs check, which hashes a password, under the login rate
// limit, with at most two Argon2id runs at a time. It returns "" or the
// message key and HTTP status of the failure: wrong when check says no.
func (s *Server) limitedCheck(r *http.Request, wrong string, check func() bool) (string, int) {
	key := clientKey(r)
	if s.srvLimit.Blocked(key) {
		return "login.error.ratelimit", http.StatusTooManyRequests
	}
	// Argon2id takes 64 MiB per run: limit the runs in parallel, and count
	// the attempt before hashing so that parallel requests cannot pass the
	// rate limit together.
	select {
	case s.loginSlots <- struct{}{}:
		defer func() { <-s.loginSlots }()
	default:
		return "login.error.busy", http.StatusTooManyRequests
	}
	// Many wrong passwords, from whatever addresses: someone is guessing.
	// Every check then takes longer, holding its slot, instead of shutting
	// everybody out.
	if s.srvAll.Blocked("") {
		t := time.NewTimer(slowLogin)
		defer t.Stop()
		select {
		case <-t.C:
		case <-r.Context().Done():
			return "login.error.busy", http.StatusTooManyRequests
		}
	}
	if !s.srvLimit.Take(key) {
		return "login.error.ratelimit", http.StatusTooManyRequests
	}
	if !check() {
		s.srvAll.Fail("")
		return wrong, http.StatusUnauthorized
	}
	// Only this attempt is taken back: with a login of their own, nobody
	// gets more guesses at someone else's password.
	s.srvLimit.Forgive(key)
	return "", http.StatusOK
}

// passkeyRegisterBegin starts adding a passkey or security key to the
// account of who is signed in. It needs an approval every time, however the
// session was opened. A session that restores its account needs none: its
// user has nothing left to prove. The key then replaces the others, so their
// number and names do not matter, and the authenticator of one of them may
// be used again.
func (s *Server) passkeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	ip, ss := clientIP(r), serverSession(r)
	refuse := func(status int, key, why string) {
		s.log.Info("adding a sign-in method refused: "+why, "ip", ip)
		s.jsonError(w, r, status, key)
	}
	if s.webauthn == nil {
		refuse(http.StatusNotFound, "methods.error.webauthn_off", "webauthn is off (general.webauthn.rp_id not set)")
		return
	}
	typ := r.PostFormValue("type")
	if typ != auth.TypePasskey && typ != auth.TypeSecurityKey {
		refuse(http.StatusBadRequest, "methods.error.type", "neither a passkey nor a security key")
		return
	}
	label, ok := auth.ValidPasskeyLabel(r.PostFormValue("label"))
	if !ok {
		refuse(http.StatusBadRequest, "methods.error.label", "name missing or too long")
		return
	}
	owner := s.currentUser(r)
	u := s.serverUser(owner)
	if ss.Restoring() {
		u.creds = nil
	} else {
		if owner.HasLabel(label) {
			refuse(http.StatusConflict, "methods.error.duplicate", "name already used")
			return
		}
		if len(owner.Keys) >= auth.MaxPasskeys {
			refuse(http.StatusConflict, "passkeys.error.toomany", "too many passkeys")
			return
		}
		if !ss.TakeApproval(r.PostFormValue("approval"), actAddKey) {
			refuse(http.StatusForbidden, "methods.error.confirm", "not approved")
			return
		}
	}
	s.checkOrigin(r, "register")
	creation, data, err := s.webauthn.BeginRegistration(u, serverRegistrationOptions(u, typ, protocol.VerificationRequired)...)
	if err != nil {
		s.log.Error("server passkey registration begin", logAttrs([]any{"label", label, "ip", ip}, webauthnErrAttrs(err))...)
		s.jsonError(w, r, http.StatusInternalServerError, "methods.error.webauthn")
		return
	}
	s.ceremonies.put(ceremonyKey(ss.ID, "server-register", ""), &ceremony{data: *data, typ: typ, label: label})
	s.log.Info("server passkey registration started", "type", typ, "label", label, "ip", ip, "origin", r.Header.Get("Origin"),
		"host", r.Host, "rp_id", s.cfg.WebAuthn.RPID, "passkeys", len(owner.Keys))
	s.writeJSON(w, http.StatusOK, creation)
}

// passkeyRegisterFinish verifies the new passkey or security key and stores
// it, or restores the account with it.
func (s *Server) passkeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	ce := s.ceremonies.take(ceremonyKey(serverSession(r).ID, "server-register", ""))
	if ce == nil || s.webauthn == nil {
		s.log.Info("adding a server passkey refused: no pending registration (expired or already used)", "ip", ip)
		s.jsonError(w, r, http.StatusBadRequest, "methods.error.expired")
		return
	}
	body, err := readBody(r)
	if err != nil {
		s.log.Warn("server passkey registration: reading the response failed", "label", ce.label, "ip", ip, "err", err)
		s.jsonError(w, r, http.StatusBadRequest, "passkeys.error.webauthn")
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(body)
	if err != nil {
		s.log.Warn("server passkey registration: invalid response", logAttrs([]any{"label", ce.label, "ip", ip}, webauthnErrAttrs(err))...)
		s.jsonError(w, r, http.StatusBadRequest, "passkeys.error.webauthn")
		return
	}
	s.log.Info("server passkey registration: response received", "label", ce.label, "ip", ip,
		"credential", b64(parsed.RawID), "attachment", parsed.AuthenticatorAttachment)
	cred, err := s.webauthn.CreateCredential(s.serverUser(s.currentUser(r)), ce.data, parsed)
	if err != nil {
		s.log.Warn("server passkey registration failed", logAttrs([]any{"label", ce.label, "ip", ip}, webauthnErrAttrs(err))...)
		s.jsonError(w, r, http.StatusBadRequest, "passkeys.error.webauthn")
		return
	}
	k := newServerPasskey(cred, ce.typ, ce.label)
	if serverSession(r).Restoring() {
		s.accountRestoreWithKey(w, r, k)
		return
	}
	if _, ok := s.storeServerPasskey(w, r, parsed, cred, k, "added"); ok {
		s.writeJSON(w, http.StatusOK, map[string]string{"redirect": profileBase + "?notice=added"})
	}
}

// serverRegistrationOptions are the options of a new passkey, a discoverable
// credential, or of a security key, of which none is stored on the key; both
// not registered yet, with uv as the user verification requirement.
func serverRegistrationOptions(u *serverUser, typ string, uv protocol.UserVerificationRequirement) []webauthn.RegistrationOption {
	exclude := make([]protocol.CredentialDescriptor, 0, len(u.creds))
	for i := range u.creds {
		exclude = append(exclude, u.creds[i].Descriptor())
	}
	sel := protocol.AuthenticatorSelection{ResidentKey: protocol.ResidentKeyRequirementRequired,
		RequireResidentKey: protocol.ResidentKeyRequired(), UserVerification: uv}
	hints := []protocol.PublicKeyCredentialHints{protocol.PublicKeyCredentialHintClientDevice, protocol.PublicKeyCredentialHintHybrid}
	if typ == auth.TypeSecurityKey {
		sel.ResidentKey, sel.RequireResidentKey = protocol.ResidentKeyRequirementDiscouraged, protocol.ResidentKeyNotRequired()
		hints = []protocol.PublicKeyCredentialHints{protocol.PublicKeyCredentialHintSecurityKey}
	}
	return []webauthn.RegistrationOption{
		webauthn.WithExclusions(exclude),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation),
		webauthn.WithCredentialParameters(credentialAlgorithms()),
		webauthn.WithAuthenticatorSelection(sel),
		webauthn.WithPublicKeyCredentialHints(hints),
		// A security key turns its PRF (hmac-secret) on only when asked at
		// creation; it opens databases at the login.
		webauthn.WithExtensions(webauthn.WithExtensionPRFSupport()),
	}
}

// prfEnabled reports whether a new credential's PRF is on, for the log.
func prfEnabled(parsed *protocol.ParsedCredentialCreationData) bool {
	out := parsed.ClientExtensionResults.PRF
	return out != nil && out.Enabled != nil && *out.Enabled
}

// newServerPasskey turns a verified credential into a passkey or security
// key of an account, called label.
func newServerPasskey(cred *webauthn.Credential, typ, label string) auth.Passkey {
	var tr []string
	for _, t := range cred.Transport {
		tr = append(tr, string(t))
	}
	return auth.Passkey{Type: typ, Label: label, CredentialID: cred.ID, PublicKey: cred.PublicKey,
		AAGUID: cred.Authenticator.AAGUID, SignCount: cred.Authenticator.SignCount, Transports: tr,
		Flags: byte(cred.Flags.ProtocolValue())}
}

// storeServerPasskey adds k, made of the verified credential cred, to who
// is signed in. On failure it answers the request itself and returns false.
// how says how it was added, for the log ("added", "added at sign-in").
func (s *Server) storeServerPasskey(w http.ResponseWriter, r *http.Request, parsed *protocol.ParsedCredentialCreationData, cred *webauthn.Credential, k auth.Passkey, how string) (auth.Passkey, bool) {
	ip, label := clientIP(r), k.Label
	k.User = serverSession(r).User
	k, err := s.passkeys.Add(k)
	if err != nil {
		key := "passkeys.error.webauthn"
		switch {
		case errors.Is(err, auth.ErrPasskeyDuplicate):
			key = "methods.error.duplicate"
		case errors.Is(err, auth.ErrPasskeyKnown):
			key = "passkeys.error.known"
		case errors.Is(err, auth.ErrPasskeyTooMany):
			key = "passkeys.error.toomany"
		case errors.Is(err, auth.ErrPasskeyLabel):
			key = "methods.error.label"
		default:
			s.log.Error("saving the server passkeys", "err", err)
		}
		if key != "passkeys.error.webauthn" {
			s.log.Info("adding a server passkey refused", "reason", err, "label", label, "ip", ip)
		}
		s.jsonError(w, r, http.StatusUnprocessableEntity, key)
		return k, false
	}
	if err := s.auditServer(r.Context(), "server.passkey_add", keyText(&k)+", "+how); err != nil {
		if _, err := s.passkeys.Remove(k.User, k.ID); err != nil {
			s.log.Error("saving the server passkeys", "err", err)
		}
		s.jsonError(w, r, http.StatusInternalServerError, "error.internal")
		return k, false
	}
	s.log.Info("server passkey "+how, "type", k.Type, "label", k.Label, "ip", ip, "aaguid", hex.EncodeToString(k.AAGUID),
		"algorithm", credentialAlgorithm(cred), "transports", strings.Join(k.Transports, ","),
		"backup_eligible", cred.Flags.BackupEligible, "backed_up", cred.Flags.BackupState, "prf_enabled", prfEnabled(parsed),
		"passkeys", s.passkeys.Count(k.User))
	return k, true
}

// endPasskey signs out who used the removed passkey k to sign in, and
// closes the databases it opened in other logins, except in the server
// session keep. It returns how many logins ended.
func (s *Server) endPasskey(k auth.Passkey, keep string) int {
	n := s.auth.EndWhere("passkey removed", func(ss *auth.ServerSession) bool { return ss.Passkey == k.ID && ss.ID != keep })
	s.dbs.EndWhere("passkey removed", func(ds *session.Session) bool {
		return ds.ServerID != keep && bytes.Equal(ds.Credential(), k.CredentialID)
	})
	return n
}

// checkOrigin logs a warning when the browser's origin will not pass the
// WebAuthn checks: the most common reason a passkey cannot be created or
// used. The browser refuses a host outside rp_id itself (SecurityError);
// the server refuses an origin that is not configured.
func (s *Server) checkOrigin(r *http.Request, flow string) {
	origin := strings.ToLower(r.Header.Get("Origin"))
	if origin == "" {
		return
	}
	rpID := s.cfg.WebAuthn.RPID
	origins := s.cfg.WebAuthn.Origins
	if u, err := url.Parse(origin); err == nil {
		if h := u.Hostname(); h != rpID && !strings.HasSuffix(h, "."+rpID) {
			s.log.Warn("server passkey: the browser's host is not general.webauthn.rp_id or below it; the browser will refuse the passkey",
				"flow", flow, "origin", origin, "rp_id", rpID, "ip", clientIP(r))
			return
		}
		if u.Scheme != "https" {
			s.log.Warn("server passkey: the page is not served over HTTPS; passkeys need https:// origins",
				"flow", flow, "origin", origin, "ip", clientIP(r))
		}
	}
	if !slices.Contains(origins, origin) {
		s.log.Warn("server passkey: the browser's origin is not among general.webauthn.origins; the server will refuse the passkey",
			"flow", flow, "origin", origin, "origins", strings.Join(origins, " "), "ip", clientIP(r))
	}
}

// browserFailure is what the browser reports when navigator.credentials
// failed: the DOMException's name and message.
type browserFailure struct {
	Name    string `json:"name"`
	Message string `json:"message"`
}

// readBrowserFailure reads a browserFailure; its fields are cut to 200
// characters without control characters, as they go into the log.
func readBrowserFailure(r *http.Request) browserFailure {
	var f browserFailure
	if body, err := readBody(r); err == nil {
		json.Unmarshal(body, &f)
	}
	clean := func(v string) string {
		v = strings.Map(func(c rune) rune {
			if unicode.IsControl(c) {
				return ' '
			}
			return c
		}, v)
		if rs := []rune(v); len(rs) > 200 {
			v = string(rs[:200])
		}
		return strings.TrimSpace(v)
	}
	return browserFailure{Name: clean(f.Name), Message: clean(f.Message)}
}

// passkeyLoginAbort logs a passkey login that failed in the browser. It
// needs the started ceremony, which it ends, so that it cannot fill the log.
func (s *Server) passkeyLoginAbort(w http.ResponseWriter, r *http.Request) {
	var ce *ceremony
	if c, err := r.Cookie(preCookie); err == nil {
		ce = s.ceremonies.take(ceremonyKey(c.Value, "server-login", ""))
	}
	s.setCookie(w, r, preCookie, "", preCookiePath, -1)
	if ce == nil || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		s.jsonError(w, r, http.StatusBadRequest, "methods.error.expired")
		return
	}
	f := readBrowserFailure(r)
	s.log.Info("server passkey login failed in the browser", "ip", clientIP(r), "name", f.Name, "message", f.Message)
	w.WriteHeader(http.StatusNoContent)
}

// passkeyRegisterAbort logs a passkey registration that failed in the
// browser and ends the started ceremony.
func (s *Server) passkeyRegisterAbort(w http.ResponseWriter, r *http.Request) {
	ce := s.ceremonies.take(ceremonyKey(serverSession(r).ID, "server-register", ""))
	f := readBrowserFailure(r)
	label := ""
	if ce != nil {
		label = ce.label
	}
	s.log.Info("server passkey registration failed in the browser", "label", label, "ip", clientIP(r),
		"name", f.Name, "message", f.Message, "pending", ce != nil)
	w.WriteHeader(http.StatusNoContent)
}

// passkeyUpgradeBegin starts an automatic upgrade: right after a login
// with the password, the browser's password manager may add a
// passkey for the server login without asking (conditional create). The
// offer stands once per login and for upgradeWindow: the password the
// user just typed stands in for the one passkeyRegisterBegin asks for.
func (s *Server) passkeyUpgradeBegin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if s.webauthn == nil {
		s.jsonError(w, r, http.StatusNotFound, "methods.error.webauthn_off")
		return
	}
	if !serverSession(r).TakeUpgrade() {
		s.log.Info("automatic server passkey refused: not right after a login with the password", "ip", ip)
		s.jsonError(w, r, http.StatusForbidden, "passkeys.error.upgrade")
		return
	}
	if n := s.passkeys.Count(serverSession(r).User); n >= auth.MaxPasskeys {
		s.log.Info("automatic server passkey refused: too many passkeys", "passkeys", n, "ip", ip)
		s.jsonError(w, r, http.StatusConflict, "passkeys.error.toomany")
		return
	}
	s.checkOrigin(r, "register")
	u := s.serverUser(s.currentUser(r))
	// User verification is preferred, not required: a password manager
	// creates the passkey without asking. Signing in with it still needs
	// user verification.
	creation, data, err := s.webauthn.BeginMediatedRegistration(u, protocol.MediationConditional,
		serverRegistrationOptions(u, auth.TypePasskey, protocol.VerificationPreferred)...)
	if err != nil {
		s.log.Error("automatic server passkey begin", logAttrs([]any{"ip", ip}, webauthnErrAttrs(err))...)
		s.jsonError(w, r, http.StatusInternalServerError, "passkeys.error.webauthn")
		return
	}
	s.ceremonies.put(ceremonyKey(serverSession(r).ID, "server-upgrade", ""), &ceremony{data: *data})
	s.log.Info("automatic server passkey registration started", "ip", ip, "origin", r.Header.Get("Origin"),
		"rp_id", s.cfg.WebAuthn.RPID, "passkeys", len(u.creds))
	s.writeJSON(w, http.StatusOK, creation)
}

// passkeyUpgradeFinish verifies the passkey of an automatic upgrade and
// stores it under a name of its own.
func (s *Server) passkeyUpgradeFinish(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	ce := s.ceremonies.take(ceremonyKey(serverSession(r).ID, "server-upgrade", ""))
	if ce == nil || s.webauthn == nil {
		s.log.Info("automatic server passkey refused: no pending registration (expired or already used)", "ip", ip)
		s.jsonError(w, r, http.StatusBadRequest, "methods.error.expired")
		return
	}
	body, err := readBody(r)
	if err != nil {
		s.jsonError(w, r, http.StatusBadRequest, "passkeys.error.webauthn")
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(body)
	if err != nil {
		s.log.Warn("automatic server passkey: invalid response", logAttrs([]any{"ip", ip}, webauthnErrAttrs(err))...)
		s.jsonError(w, r, http.StatusBadRequest, "passkeys.error.webauthn")
		return
	}
	cred, err := s.webauthn.CreateCredential(s.serverUser(s.currentUser(r)), ce.data, parsed)
	if err != nil {
		s.log.Warn("automatic server passkey failed", logAttrs([]any{"ip", ip}, webauthnErrAttrs(err))...)
		s.jsonError(w, r, http.StatusBadRequest, "passkeys.error.webauthn")
		return
	}
	if _, ok := s.storeServerPasskey(w, r, parsed, cred, newServerPasskey(cred, auth.TypePasskey, s.autoPasskeyLabel(r)), "added at sign-in"); ok {
		s.writeJSON(w, http.StatusOK, map[string]bool{"added": true})
	}
}

// autoPasskeyLabel names a passkey added by an automatic upgrade: "Added
// at sign-in" and the date, numbered when that name is taken.
func (s *Server) autoPasskeyLabel(r *http.Request) string {
	base := s.printer(r).T("passkeys.auto.label", time.Now().Format(time.DateOnly))
	label := base
	for n := 2; s.passkeys.HasLabel(serverSession(r).User, label); n++ {
		label = fmt.Sprintf("%s (%d)", base, n)
	}
	return label
}
