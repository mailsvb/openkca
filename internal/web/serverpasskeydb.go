package web

import (
	"bytes"
	"errors"
	"net/http"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/mailsvb/openkca/internal/auth"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/store"
	"github.com/mailsvb/openkca/internal/vault"
)

// A database may open with a passkey of the server login (unlock method
// type server_passkey): its PRF output for the server's salt, which every
// server passkey login asks for, wraps the database's data key. The login
// with that passkey then opens the database too (openWithServerPasskey).

// errServerPasskeyGone means the server passkey of a server_passkey method
// was removed from the server login.
var errServerPasskeyGone = errors.New("the server passkey of this unlock method was removed")

// verifyServerSlot checks an assertion of a server passkey in a database's
// ceremony (its login or re-confirmation), which allowed the database's
// own keys and its server passkeys. The key and counter come from the
// server login (server-passkeys.json): a passkey removed there no longer
// opens the database.
//
// The passkey must be one of who is signed in. The library binds a ceremony
// to one user handle and wants the user to own every allowed credential,
// while a server passkey answers with that user's handle. So the check runs
// with that handle, and a user
// holding the ceremony's credentials, in which the server passkey's entry
// is the server login's.
func (s *Server) verifyServerSlot(r *http.Request, u *dbUser, ce *ceremony, parsed *protocol.ParsedCredentialAssertionData) (*webauthn.Credential, error) {
	k, ok := s.passkeys.ByCredential(parsed.RawID)
	if !ok || k.User != serverSession(r).User {
		return nil, errServerPasskeyGone
	}
	v := &dbUser{id: s.passkeys.Handle(k.User), name: u.name, display: u.display}
	for _, c := range u.creds {
		if !bytes.Equal(c.ID, k.CredentialID) {
			v.creds = append(v.creds, c)
		}
	}
	v.creds = append(v.creds, passkeyCredential(&k))
	data := ce.data
	data.UserID = v.id
	cred, err := s.webauthn.ValidateLogin(v, data, parsed)
	if err != nil {
		return nil, err
	}
	if err := s.passkeys.Used(cred.ID, cred.Authenticator.SignCount); err != nil {
		s.log.Error("saving the server passkeys", "err", err)
	}
	return cred, nil
}

// serverSlotsFree returns the user owner with those server passkeys that
// do not open the database yet (ms are its unlock methods).
func (s *Server) serverSlotsFree(owner auth.User, ms []db.UnlockMethod) *serverUser {
	have := map[string]bool{}
	for i := range ms {
		if ms[i].ServerPasskey() {
			have[string(ms[i].CredentialID)] = true
		}
	}
	u := &serverUser{id: s.passkeys.Handle(owner.ID), name: owner.Username}
	for _, k := range s.passkeys.List(owner.ID) {
		if !have[string(k.CredentialID)] {
			u.creds = append(u.creds, passkeyCredential(&k))
		}
	}
	return u
}

// serverSlotBegin starts adding a server passkey to the database: one
// assertion with the server passkeys that do not open it yet, asking for
// their PRF output for the server's salt.
func (s *Server) serverSlotBegin(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	if s.webauthn == nil || s.passkeys == nil {
		s.jsonError(w, r, http.StatusNotFound, "methods.error.webauthn_off")
		return
	}
	if s.passkeys.Count(serverSession(r).User) == 0 {
		s.jsonError(w, r, http.StatusNotFound, "methods.new.server-passkey.none")
		return
	}
	ms, err := ds.Handle.Methods(r.Context())
	if err != nil {
		s.jsonError(w, r, http.StatusInternalServerError, "methods.error.webauthn")
		return
	}
	n := 0
	for i := range ms {
		if ms[i].WebAuthn() {
			n++
		}
	}
	if n >= store.MaxWebAuthn {
		s.jsonError(w, r, http.StatusConflict, "methods.error.toomany")
		return
	}
	u := s.serverSlotsFree(s.currentUser(r), ms)
	if len(u.creds) == 0 {
		s.jsonError(w, r, http.StatusConflict, "methods.error.serverpasskey_all")
		return
	}
	if !s.mayAdd(w, r, actAddServerPasskey) {
		return
	}
	salt := s.passkeys.PRFSalt()
	opts, data, err := s.webauthn.BeginLogin(u, webauthn.WithUserVerification(protocol.VerificationRequired),
		webauthn.WithAssertionExtensions(webauthn.WithExtensionPRF(protocol.PRFValues{First: salt})))
	if err != nil {
		s.log.Error("server passkey for a database: begin", logAttrs([]any{"db", ds.DBName}, webauthnErrAttrs(err))...)
		s.jsonError(w, r, http.StatusInternalServerError, "methods.error.webauthn")
		return
	}
	s.ceremonies.put(ceremonyKey(serverSession(r).ID, "server-slot", ds.DBName), &ceremony{data: *data, prfSalt: salt})
	s.writeJSON(w, http.StatusOK, opts)
}

// serverSlotFinish needs no approval: only serverSlotBegin, which had one,
// starts the ceremony. It checks the assertion and stores the server passkey as
// an unlock method of the database, named like the passkey.
func (s *Server) serverSlotFinish(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	ip := clientIP(r)
	ce := s.ceremonies.take(ceremonyKey(serverSession(r).ID, "server-slot", ds.DBName))
	if ce == nil || s.webauthn == nil || s.passkeys == nil {
		s.jsonError(w, r, http.StatusBadRequest, "methods.error.expired")
		return
	}
	body, err := readBody(r)
	if err != nil {
		s.jsonError(w, r, http.StatusBadRequest, "methods.error.webauthn")
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		s.log.Warn("server passkey for a database: invalid response", logAttrs([]any{"db", ds.DBName, "ip", ip}, webauthnErrAttrs(err))...)
		s.jsonError(w, r, http.StatusBadRequest, "methods.error.webauthn")
		return
	}
	cred, err := s.webauthn.ValidateLogin(s.serverUser(s.currentUser(r)), ce.data, parsed)
	if err != nil {
		s.log.Warn("server passkey for a database: assertion failed", logAttrs([]any{"db", ds.DBName, "ip", ip}, webauthnErrAttrs(err))...)
		s.jsonError(w, r, http.StatusUnauthorized, "methods.error.assertion")
		return
	}
	k, ok := s.passkeys.ByCredential(cred.ID)
	if !ok || k.User != serverSession(r).User {
		s.jsonError(w, r, http.StatusUnauthorized, "methods.error.assertion")
		return
	}
	prf := prfResult(parsed.ClientExtensionResults)
	if prf == nil {
		s.log.Info("server passkey for a database refused: the passkey gave no PRF output", "db", ds.DBName, "passkey", k.Label, "ip", ip)
		s.jsonError(w, r, http.StatusUnprocessableEntity, "methods.error.noprf")
		return
	}
	defer clear(prf)
	if err := s.passkeys.Used(cred.ID, cred.Authenticator.SignCount); err != nil {
		s.log.Error("saving the server passkeys", "err", err)
	}
	if _, dup := ds.Handle.ServerPasskeyMethod(r.Context(), k.CredentialID); dup {
		s.jsonError(w, r, http.StatusConflict, "methods.error.serverpasskey_all")
		return
	}
	m := db.UnlockMethod{Type: vault.SlotServerPasskey, Label: k.Label, CredentialID: k.CredentialID,
		PublicKey: k.PublicKey, SignCount: cred.Authenticator.SignCount, PRFSalt: ce.prfSalt,
		Transports: strings.Join(k.Transports, ","), AAGUID: k.AAGUID, Flags: k.Flags}
	if _, err := ds.Handle.AddWebAuthn(r.Context(), ds.Keyring(), m, prf); err != nil {
		key := "methods.error.webauthn"
		switch {
		case errors.Is(err, store.ErrTooManyMethods):
			key = "methods.error.toomany"
		case errors.Is(err, store.ErrBadLabel):
			key = "methods.error.label"
		}
		s.log.Warn("storing a server passkey for a database failed", "db", ds.DBName, "err", err)
		s.jsonError(w, r, http.StatusUnprocessableEntity, key)
		return
	}
	s.recovered(r, ds)
	s.log.Info("unlock method added", "db", ds.DBName, "type", m.Type, "passkey", k.Label, "ip", ip)
	s.writeJSON(w, http.StatusOK, map[string]string{"redirect": dbPath(ds.DBName) + "methods?notice=added"})
}
