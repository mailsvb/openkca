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

// preCookie names the browser during a passkey login, before it has a
// server session; it only finds the started ceremony again.
const preCookie = "okca_pre"

const preCookiePath = "/login/passkey/"

// serverUser presents a user to the WebAuthn library, with every passkey
// they registered.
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
	u := &serverUser{id: s.passkeys.Handle(owner.ID), name: owner.Username}
	for _, k := range s.passkeys.List(owner.ID) {
		u.creds = append(u.creds, passkeyCredential(&k))
	}
	return u
}

// passkeyLogin reports whether the login page offers passkeys: somebody
// has one.
func (s *Server) passkeyLogin() bool {
	return s.webauthn != nil && s.passkeys != nil && s.passkeys.Total() > 0
}

// hasPasskey reports whether who is signed in has a passkey.
func (s *Server) hasPasskey(r *http.Request) bool {
	return s.webauthn != nil && s.passkeys != nil && s.passkeys.Count(serverSession(r).User) > 0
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
		"passkeys", s.passkeys.Total(), "autofill", conditional}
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
		s.passkeyRefused(w, r, parsed)
		return
	}
	k, ok := s.passkeys.ByCredential(cred.ID)
	if !ok {
		// Removed between the check and now.
		s.log.Info("server passkey login refused: the passkey was removed meanwhile", "ip", ip)
		s.passkeyRefused(w, r, parsed)
		return
	}
	s.passkeyUsed(r, &k, cred)
	s.srvLimit.Forgive(clientKey(r)) // it was no guess
	u, ok := s.users.ByID(k.User)
	if !ok || u.Disabled {
		s.log.Warn("server login with a passkey failed", "reason", "the user is deactivated", "username", u.Username, "ip", ip)
		s.auditServerFailure(r, "server.login_failed", "passkey: "+u.Username+" is deactivated")
		s.jsonError(w, r, http.StatusForbidden, "login.error.disabled")
		return
	}
	ss := s.startServerSession(w, r, u, "passkey", &k)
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
	if err := s.passkeys.Used(cred.ID, cred.Authenticator.SignCount); err != nil {
		s.log.Error("saving the server passkeys", "err", err)
	}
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
			s.log.Warn("server passkey login: database not opened: its server passkey method was made for another salt in server-passkeys.json",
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
func (s *Server) passkeyRefused(w http.ResponseWriter, r *http.Request, parsed *protocol.ParsedCredentialAssertionData) {
	out := map[string]any{"error": s.printer(r).T("passkeys.error.assertion")}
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

// passkeyRegisterBegin starts adding a passkey to the server login. It
// needs a confirmation every time, however the session was opened.
func (s *Server) passkeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if s.webauthn == nil || s.passkeys == nil {
		s.log.Info("adding a server passkey refused: webauthn is off (general.webauthn.rp_id not set)", "ip", ip)
		s.jsonError(w, r, http.StatusNotFound, "methods.error.webauthn_off")
		return
	}
	label, ok := auth.ValidPasskeyLabel(r.PostFormValue("label"))
	if !ok {
		s.log.Info("adding a server passkey refused: name missing or too long", "ip", ip)
		s.jsonError(w, r, http.StatusBadRequest, "methods.error.label")
		return
	}
	if s.passkeys.HasLabel(serverSession(r).User, label) {
		s.log.Info("adding a server passkey refused: name already used", "label", label, "ip", ip)
		s.jsonError(w, r, http.StatusConflict, "passkeys.error.duplicate")
		return
	}
	if n := s.passkeys.Count(serverSession(r).User); n >= auth.MaxPasskeys {
		s.log.Info("adding a server passkey refused: too many passkeys", "label", label, "passkeys", n, "ip", ip)
		s.jsonError(w, r, http.StatusConflict, "passkeys.error.toomany")
		return
	}
	if key, status := s.accountConfirmed(r, actPasskeyAdd); key != "" {
		s.log.Info("adding a server passkey refused", "reason", key, "label", label, "ip", ip)
		s.jsonError(w, r, status, key)
		return
	}
	s.checkOrigin(r, "register")
	u := s.serverUser(s.currentUser(r))
	creation, data, err := s.webauthn.BeginRegistration(u, serverRegistrationOptions(u, protocol.VerificationRequired)...)
	if err != nil {
		s.log.Error("server passkey registration begin", logAttrs([]any{"label", label, "ip", ip}, webauthnErrAttrs(err))...)
		s.jsonError(w, r, http.StatusInternalServerError, "passkeys.error.webauthn")
		return
	}
	s.ceremonies.put(ceremonyKey(serverSession(r).ID, "server-register", ""), &ceremony{data: *data, label: label})
	s.log.Info("server passkey registration started", "label", label, "ip", ip, "origin", r.Header.Get("Origin"),
		"host", r.Host, "rp_id", s.cfg.WebAuthn.RPID, "passkeys", len(u.creds))
	s.writeJSON(w, http.StatusOK, creation)
}

// passkeyRegisterFinish verifies the new passkey and stores it.
func (s *Server) passkeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	ce := s.ceremonies.take(ceremonyKey(serverSession(r).ID, "server-register", ""))
	if ce == nil || s.webauthn == nil || s.passkeys == nil {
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
	if _, ok := s.storeServerPasskey(w, r, parsed, cred, ce.label, "added"); ok {
		s.writeJSON(w, http.StatusOK, map[string]string{"redirect": "/profile?notice=passkey-added"})
	}
}

// serverRegistrationOptions are the options of a new server passkey: a
// discoverable credential that is not registered yet, with uv as its user
// verification requirement.
func serverRegistrationOptions(u *serverUser, uv protocol.UserVerificationRequirement) []webauthn.RegistrationOption {
	exclude := make([]protocol.CredentialDescriptor, 0, len(u.creds))
	for i := range u.creds {
		exclude = append(exclude, u.creds[i].Descriptor())
	}
	return []webauthn.RegistrationOption{
		webauthn.WithExclusions(exclude),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation),
		webauthn.WithCredentialParameters(credentialAlgorithms()),
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey: protocol.ResidentKeyRequirementRequired, RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification: uv}),
		webauthn.WithPublicKeyCredentialHints([]protocol.PublicKeyCredentialHints{
			protocol.PublicKeyCredentialHintClientDevice, protocol.PublicKeyCredentialHintHybrid}),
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

// storeServerPasskey saves a verified new passkey under label. On failure
// it answers the request itself and returns false. how says how it was
// added, for the log ("added", "added at sign-in").
func (s *Server) storeServerPasskey(w http.ResponseWriter, r *http.Request, parsed *protocol.ParsedCredentialCreationData, cred *webauthn.Credential, label, how string) (auth.Passkey, bool) {
	ip := clientIP(r)
	var tr []string
	for _, t := range cred.Transport {
		tr = append(tr, string(t))
	}
	k, err := s.passkeys.Add(auth.Passkey{User: serverSession(r).User, Label: label, CredentialID: cred.ID, PublicKey: cred.PublicKey,
		AAGUID: cred.Authenticator.AAGUID, SignCount: cred.Authenticator.SignCount, Transports: tr,
		Flags: byte(cred.Flags.ProtocolValue())})
	if err != nil {
		key := "passkeys.error.webauthn"
		switch {
		case errors.Is(err, auth.ErrPasskeyDuplicate):
			key = "passkeys.error.duplicate"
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
	if err := s.auditServer(r.Context(), "server.passkey_add", k.Label+", "+how); err != nil {
		if _, _, err := s.passkeys.Remove(k.User, k.ID); err != nil {
			s.log.Error("saving the server passkeys", "err", err)
		}
		s.jsonError(w, r, http.StatusInternalServerError, "error.internal")
		return k, false
	}
	s.log.Info("server passkey "+how, "label", k.Label, "ip", ip, "aaguid", hex.EncodeToString(k.AAGUID),
		"algorithm", credentialAlgorithm(cred), "transports", strings.Join(tr, ","),
		"backup_eligible", cred.Flags.BackupEligible, "backed_up", cred.Flags.BackupState, "prf_enabled", prfEnabled(parsed),
		"passkeys", s.passkeys.Count(k.User))
	return k, true
}

// passkeyDelete removes a passkey from the server login and signs out who
// used it to sign in, in other browsers: it may be on a lost device. Like
// adding one it needs a confirmation: browsers forget a removed passkey.
func (s *Server) passkeyDelete(w http.ResponseWriter, r *http.Request) {
	if s.passkeys == nil {
		http.NotFound(w, r)
		return
	}
	if key, status := s.accountConfirmed(r, actPasskeyRemove+r.PathValue("id")); key != "" {
		s.profileRefused(w, r, status, r.PathValue("id"), key, nil)
		return
	}
	label := r.PathValue("id")
	user := serverSession(r).User
	for _, k := range s.passkeys.List(user) {
		if k.ID == label {
			label = k.Label
			if err := s.auditServer(r.Context(), "server.passkey_remove", label); err != nil {
				s.fail(w, r, err)
				return
			}
		}
	}
	k, ok, err := s.passkeys.Remove(user, r.PathValue("id"))
	if err != nil {
		s.auditServerFailure(r, "server.passkey_remove", label)
		s.fail(w, r, err)
		return
	}
	if !ok {
		s.log.Info("removing a server passkey: not found", "id", r.PathValue("id"), "ip", clientIP(r))
		http.NotFound(w, r)
		return
	}
	n := s.endPasskey(k, serverSession(r).ID)
	s.log.Info("server passkey removed", "label", k.Label, "ip", clientIP(r), "sessions_ended", n)
	http.Redirect(w, r, "/profile?notice=passkey-removed", http.StatusSeeOther)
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
	if s.webauthn == nil || s.passkeys == nil {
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
		serverRegistrationOptions(u, protocol.VerificationPreferred)...)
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
	if ce == nil || s.webauthn == nil || s.passkeys == nil {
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
	if _, ok := s.storeServerPasskey(w, r, parsed, cred, s.autoPasskeyLabel(r), "added at sign-in"); ok {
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
