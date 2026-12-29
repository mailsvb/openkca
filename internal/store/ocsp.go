package store

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/ocsp"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/vault"
)

// Lifetimes of the certificates that sign OCSP responses. Clients do not
// check whether they are revoked (noCheck), so the automatic ones are
// short-lived and renewed after half their time. A CA whose key has its
// own password needs a hand for each one, so those last longer.
const (
	OCSPResponderDays       = 30
	OCSPManualResponderDays = 365
	// ocspBackdate covers clients whose clock is behind.
	ocspBackdate = time.Hour
)

// OCSPStatus says whether OpenKCA answers OCSP requests for a CA.
type OCSPStatus string

const (
	OCSPReady   OCSPStatus = "ready"   // it has a responder
	OCSPPending OCSPStatus = "pending" // it gets a responder on its own
	OCSPOwnPass OCSPStatus = "ownpass" // the key has its own password: a responder must be issued by hand
	OCSPNoKey   OCSPStatus = "nokey"   // no private key in the database
	OCSPExpired OCSPStatus = "expired" // the CA is not valid now
	OCSPOff     OCSPStatus = "off"     // switched off for this CA
)

// sameCA returns the live CA certificates with ca's name and key, ca
// included: a renewed CA and the certificate it replaces. To a client they
// are one issuer.
func sameCA(snap *db.Snapshot, ca *db.Cert) []*db.Cert {
	id := caIdentity(ca)
	var out []*db.Cert
	for _, c := range snap.Certs {
		if c.CA && c.Authority != nil && caIdentity(c) == id {
			out = append(out, c)
		}
	}
	return out
}

// caIdentity is the name and key of a CA certificate.
func caIdentity(c *db.Cert) string {
	spki, err := pki.CertSPKI(c.DER)
	if err != nil {
		return "\x00" + c.UUID
	}
	return string(c.Subject) + "\x00" + string(db.Fingerprint(spki))
}

func validAt(c *db.Cert, now time.Time) bool {
	return !now.Before(c.NotBefore) && now.Before(c.NotAfter)
}

// OCSPResponderOf returns the responder that signs for ca, nil if there is
// none valid at now.
func OCSPResponderOf(snap *db.Snapshot, ca *db.Cert, now time.Time) *db.OCSPResponder {
	var best *db.OCSPResponder
	for _, c := range sameCA(snap, ca) {
		for _, r := range snap.Responders {
			if r.CAID == c.ID && !now.Before(r.NotBefore) && now.Before(r.NotAfter) && (best == nil || r.NotAfter.After(best.NotAfter)) {
				best = r
			}
		}
	}
	return best
}

// OCSPStatusOf reports whether a CA's OCSP requests are answered, provided
// that the database is kept open in the background.
func OCSPStatusOf(snap *db.Snapshot, ca *db.Cert, now time.Time) OCSPStatus {
	switch {
	case ca.Authority == nil || ca.Authority.OCSP == db.OCSPOff:
		return OCSPOff
	case !validAt(ca, now):
		return OCSPExpired
	case OCSPResponderOf(snap, ca, now) != nil:
		return OCSPReady
	}
	switch AutoCRLState(snap, ca) {
	case AutoCRLOn:
		return OCSPPending
	case AutoCRLOwnPass:
		return OCSPOwnPass
	}
	return OCSPNoKey
}

// Answers reports whether this status means that requests are answered,
// now or in a moment.
func (s OCSPStatus) Answers() bool { return s == OCSPReady || s == OCSPPending }

// ServesOCSP reports whether OpenKCA can answer OCSP requests for the
// database: the publication server runs and the database is kept open in
// the background.
func (s *Store) ServesOCSP(name string) bool {
	c, ok := s.ConfiguredDB(name)
	return s.OCSP && ok && c.Background
}

// OCSPURLs returns the addresses of the OCSP responder, one per base URL.
func (s *Store) OCSPURLs() []string {
	if !s.OCSP {
		return nil
	}
	return pki.OCSPURLs(s.BaseURLs)
}

// IssueOCSPResponder issues the certificate that signs a CA's OCSP
// responses, with a new key, for days or as long as the CA is valid. It
// replaces the CA's earlier one. kp holds the CA key's own password, if it
// has one.
func (h *Handle) IssueOCSPResponder(ctx context.Context, caID int64, days int, kr *vault.Keyring, kp KeyPasswords) (err error) {
	defer h.failed(ctx, &err, "ocsp.responder", caID)
	return h.issueOCSPResponder(ctx, caID, days, kr, kp)
}

func (h *Handle) issueOCSPResponder(ctx context.Context, caID int64, days int, kr *vault.Keyring, kp KeyPasswords) error {
	snap, err := h.Snapshot(ctx)
	if err != nil {
		return err
	}
	ca := findCert(snap, caID)
	if ca == nil || !ca.CA {
		return errors.New("not a CA certificate")
	}
	now := time.Now()
	if !validAt(ca, now) {
		return errors.New("the CA certificate is not valid now")
	}
	cc, err := pki.ParseCertificate(ca.DER)
	if err != nil {
		return err
	}
	pub, err := pki.ParsePublicKey(cc.RawSubjectPublicKeyInfo)
	if err != nil {
		return err
	}
	key, err := pki.GenerateKey(pki.OCSPKeySpec(pub))
	if err != nil {
		return err
	}
	spki, err := pki.MarshalPublicKey(key.Public())
	if err != nil {
		return err
	}
	name := cc.Subject.CommonName
	if name == "" {
		name = ca.Name
	}
	subject, err := pki.BuildName([]pki.DNAttr{{Name: "CN", Value: truncate(name, 48) + " OCSP responder"}}, snap.Settings["string_opt"])
	if err != nil {
		return err
	}
	exts, err := pki.BuildExtensions(pki.ExtSpec{CA: 2, BCCritical: true, SubKey: true, AuthKey: true, KeyUse: 1, KUCritical: true,
		EKU: []string{"OCSPSigning"}, AdvExt: "noCheck = ignored"},
		pki.ExtContext{SubjectSPKI: spki, Subject: subject, IssuerSPKI: cc.RawSubjectPublicKeyInfo, IssuerSKI: cc.SubjectKeyId,
			IssuerName: cc.RawIssuer, IssuerSerial: cc.SerialNumber, NoNetscape: true})
	if err != nil {
		return err
	}
	cr := pki.CertRequest{Subject: subject, SPKI: spki, NotBefore: now.Add(-ocspBackdate), NotAfter: now.AddDate(0, 0, days),
		Extensions: exts, Hash: Hash(snap)}
	if cr.NotBefore.Before(ca.NotBefore) {
		cr.NotBefore = ca.NotBefore
	}
	if cr.NotAfter.After(ca.NotAfter) {
		cr.NotAfter = ca.NotAfter
	}
	der, err := h.signCert(ctx, snap, ca, &cr, kr, kp)
	if err != nil {
		return err
	}
	private, err := sealKey(kr, key, spki)
	if err != nil {
		return err
	}
	var replaces []int64
	for _, c := range sameCA(snap, ca) {
		replaces = append(replaces, c.ID)
	}
	err = h.DB.Write(ctx, func(tx *db.Tx) error {
		r := &db.OCSPResponder{CAID: caID, Cert: der, SPKI: spki, Private: private, NotBefore: cr.NotBefore, NotAfter: cr.NotAfter}
		if err := tx.SetOCSPResponder(ctx, r, replaces); err != nil {
			return err
		}
		return tx.Record(ctx, db.AuditEntry{Action: "ocsp.responder", ItemID: caID,
			Detail: "valid until " + cr.NotAfter.UTC().Format(time.DateOnly), Data: certData(der, ca)})
	})
	h.changed(ctx)
	return err
}

func truncate(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// RenewOCSPResponders issues a responder for every live CA that has none
// or whose responder has passed half its time, as far as the keyring alone
// opens the CA's key. It returns the CAs it issued for; one that fails is
// logged and skipped.
func (h *Handle) RenewOCSPResponders(ctx context.Context, kr *vault.Keyring, now time.Time) ([]int64, error) {
	if !h.store.OCSP {
		return nil, nil
	}
	h.ocspMu.Lock()
	defer h.ocspMu.Unlock()
	snap, err := h.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	if h.ocspFailed == nil {
		h.ocspFailed = map[int64]string{}
	}
	var issued []int64
	cas := currentCAs(snap, now)
	maps.DeleteFunc(h.ocspFailed, func(id int64, _ string) bool {
		return !slices.ContainsFunc(cas, func(c *db.Cert) bool { return c.ID == id })
	})
	for _, ca := range cas {
		if ca.Authority.OCSP == db.OCSPOff || AutoCRLState(snap, ca) != AutoCRLOn {
			delete(h.ocspFailed, ca.ID)
			continue
		}
		if r := OCSPResponderOf(snap, ca, now); r != nil {
			// One that ends with the CA cannot be made to last longer.
			if now.Before(r.NotBefore.Add(r.NotAfter.Sub(r.NotBefore)/2)) || !r.NotAfter.Before(ca.NotAfter) {
				delete(h.ocspFailed, ca.ID)
				continue
			}
		}
		if err := h.issueOCSPResponder(ctx, ca.ID, OCSPResponderDays, kr, nil); err != nil {
			slog.Error("issuing an OCSP responder certificate failed", "db", h.Name, "ca", ca.Name, "err", err)
			if h.ocspFailed[ca.ID] != err.Error() { // tried again every minute
				h.AuditFailure(ctx, "ocsp.responder", ca.ID, err.Error())
				h.ocspFailed[ca.ID] = err.Error()
			}
			continue
		}
		delete(h.ocspFailed, ca.ID)
		slog.Info("OCSP responder certificate issued", "db", h.Name, "ca", ca.Name)
		issued = append(issued, ca.ID)
	}
	return issued, nil
}

// OCSPResponderDue returns the CAs whose responder was issued by hand and
// needs another one: it expired or is past most of its time.
func OCSPResponderDue(snap *db.Snapshot, now time.Time) []*db.Cert {
	var out []*db.Cert
	for _, ca := range currentCAs(snap, now) {
		if ca.Authority.OCSP == db.OCSPOff || AutoCRLState(snap, ca) != AutoCRLOwnPass {
			continue
		}
		had := slices.ContainsFunc(snap.Responders, func(r *db.OCSPResponder) bool { return r.CAID == ca.ID })
		r := OCSPResponderOf(snap, ca, now)
		if r == nil && had || r != nil && r.NotAfter.Before(ca.NotAfter) &&
			now.After(r.NotBefore.Add(r.NotAfter.Sub(r.NotBefore)*8/10)) {
			out = append(out, ca)
		}
	}
	return out
}

// currentCAs returns the CAs valid at now, of those with the same name and
// key only the one valid longest, by item ID.
func currentCAs(snap *db.Snapshot, now time.Time) []*db.Cert {
	best := map[string]*db.Cert{}
	for _, c := range snap.Certs {
		if !c.CA || c.Authority == nil || !validAt(c, now) {
			continue
		}
		id := caIdentity(c)
		if b := best[id]; b == nil || c.NotAfter.After(b.NotAfter) || c.NotAfter.Equal(b.NotAfter) && c.ID > b.ID {
			best[id] = c
		}
	}
	out := make([]*db.Cert, 0, len(best))
	for _, c := range best {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// OCSPIssuer is a CA whose OCSP requests are answered.
type OCSPIssuer struct {
	Identity  string // the CA's name and key
	Name      string
	Unknown   string // what to say of an unknown serial number (db.OCSPModes)
	Responder *x509.Certificate
	Key       crypto.Signer

	responder int64 // its row
	revoked   map[string]*db.Revocation

	mu     sync.RWMutex
	issued map[string]bool // grows while the index is in use (mu)
}

func (i *OCSPIssuer) add(serial string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.issued[serial] = true
}

// Status returns whether the CA issued a certificate with this serial
// number (pki.SerialHex) and its revocation, nil if there is none.
func (i *OCSPIssuer) Status(serial string) (issued bool, rev *db.Revocation) {
	rev = i.revoked[serial]
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.issued[serial] || rev != nil, rev
}

// OCSPIndex holds what is needed to answer the OCSP requests for the CAs
// of a database without asking the database. All that changes in it is that
// certificates are added which were unknown before: what it said of any
// other certificate stays true.
type OCSPIndex struct {
	until   time.Time // when a responder or CA in it expires
	issuers map[string]*OCSPIssuer
	list    []*OCSPIssuer

	// For extend, which only OCSPIndex calls:
	gen    uint64                // of the snapshot it was made from
	certs  int                   // how many certificates of it are in the index
	byItem map[int64]*OCSPIssuer // by CA certificate, nil for a CA not answered here
}

// extend adds the certificates that are new in snap; false when the index
// has to be made again.
func (x *OCSPIndex) extend(snap *db.Snapshot, now time.Time) bool {
	if x == nil || x.gen != snap.Gen || !now.Before(x.until) {
		return false
	}
	added := snap.Certs[x.certs:]
	if len(x.list) > 0 {
		for _, c := range added {
			// Without a known issuer, its signature has to be checked.
			if _, ok := x.byItem[c.IssuerID]; !ok {
				return false
			}
		}
		for _, c := range added {
			if i := x.byItem[c.IssuerID]; i != nil {
				i.add(c.Serial)
			}
		}
	}
	x.certs = len(snap.Certs)
	return true
}

// Issuer returns the CA that a request names (ocsp.CertID.Key), nil if it
// is not answered here.
func (x *OCSPIndex) Issuer(key string) *OCSPIssuer {
	if x == nil {
		return nil
	}
	return x.issuers[key]
}

// Issuers returns the CAs that are answered.
func (x *OCSPIndex) Issuers() []*OCSPIssuer {
	if x == nil {
		return nil
	}
	return x.list
}

// OCSPIndex returns the current index: prev itself, extended if need be,
// when nothing but new certificates came since it was made. Only one call
// at a time may use the same prev.
func (h *Handle) OCSPIndex(ctx context.Context, kr *vault.Keyring, prev *OCSPIndex, now time.Time) (*OCSPIndex, error) {
	snap, err := h.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	if prev.extend(snap, now) {
		return prev, nil
	}
	rows, err := h.DB.OCSPResponders(ctx)
	if err != nil {
		return nil, err
	}
	private := map[int64][]byte{}
	for _, r := range rows {
		private[r.ID] = r.Private
	}
	x := &OCSPIndex{gen: snap.Gen, certs: len(snap.Certs), until: now.AddDate(1, 0, 0), issuers: map[string]*OCSPIssuer{}}
	soon := func(t time.Time) {
		if t.After(now) && t.Before(x.until) {
			x.until = t
		}
	}
	byIdentity, bySubject := map[string]*OCSPIssuer{}, map[string][]*OCSPIssuer{}
	parsed := map[*OCSPIssuer]*x509.Certificate{}
	for _, c := range snap.Certs {
		if c.CA {
			soon(c.NotBefore)
			soon(c.NotAfter)
		}
	}
	for _, ca := range currentCAs(snap, now) {
		r := OCSPResponderOf(snap, ca, now)
		if ca.Authority.OCSP == db.OCSPOff || r == nil {
			continue
		}
		soon(r.NotAfter)
		i := &OCSPIssuer{Identity: caIdentity(ca), Name: ca.Name, Unknown: ca.Authority.OCSP, responder: r.ID,
			issued: map[string]bool{}, revoked: map[string]*db.Revocation{}}
		cc, err := pki.ParseCertificate(ca.DER)
		if err != nil {
			slog.Error("OCSP: a CA certificate cannot be read", "db", h.Name, "ca", ca.Name, "err", err)
			continue
		}
		if err := i.open(prev, r, private[r.ID], kr); err != nil {
			slog.Error("OCSP: a responder's key does not open", "db", h.Name, "ca", ca.Name, "err", err)
			continue
		}
		keys, err := ocsp.IssuerKeys(cc)
		if err != nil {
			slog.Error("OCSP: a CA's key cannot be read", "db", h.Name, "ca", ca.Name, "err", err)
			continue
		}
		for _, k := range keys {
			x.issuers[k] = i
		}
		x.list = append(x.list, i)
		byIdentity[i.Identity] = i
		bySubject[string(ca.Subject)] = append(bySubject[string(ca.Subject)], i)
		parsed[i] = cc
	}
	if len(x.list) == 0 {
		return x, nil
	}
	certs, err := h.DB.IssuedCerts(ctx)
	if err != nil {
		return nil, err
	}
	// By item: CAs in the trash too, which certificates may still be
	// linked to.
	x.byItem = map[int64]*OCSPIssuer{}
	for _, c := range certs {
		if c.CA {
			x.byItem[c.ID] = byIdentity[c.Subject+"\x00"+c.Key]
		}
	}
	for _, c := range certs {
		if i, ok := x.byItem[c.IssuerID]; ok {
			if i != nil {
				i.issued[c.Serial] = true
			}
			continue // nil: another CA's
		}
		// Not linked, but issued under the name of a CA here: its
		// signature tells by which.
		for _, i := range bySubject[c.Issuer] {
			ok, err := h.issuedBy(ctx, c.ID, i, parsed[i])
			if err != nil {
				return nil, err
			}
			if ok {
				i.issued[c.Serial] = true
			}
		}
	}
	for _, r := range snap.Revocations {
		i := x.byItem[r.CAID]
		if i == nil {
			continue
		}
		if old := i.revoked[r.Serial]; old == nil || r.Date.Before(old.Date) {
			i.revoked[r.Serial] = r
		}
	}
	return x, nil
}

// open sets the responder's certificate and key, taken from prev when it
// has the same responder.
func (i *OCSPIssuer) open(prev *OCSPIndex, r *db.OCSPResponder, private []byte, kr *vault.Keyring) error {
	if prev != nil {
		if k := slices.IndexFunc(prev.list, func(o *OCSPIssuer) bool { return o.responder == r.ID }); k >= 0 {
			i.Responder, i.Key = prev.list[k].Responder, prev.list[k].Key
			return nil
		}
	}
	der, err := kr.Open(private, r.SPKI)
	if err != nil {
		return err
	}
	defer clear(der)
	if i.Key, err = pki.ParsePKCS8(der); err != nil {
		return err
	}
	i.Responder, err = pki.ParseCertificate(r.Cert)
	return err
}

// issuedBy checks a certificate's signature with a CA and remembers the
// result: neither changes.
func (h *Handle) issuedBy(ctx context.Context, certID int64, i *OCSPIssuer, ca *x509.Certificate) (bool, error) {
	key := fmt.Sprint(certID, "/", i.Identity)
	if v, ok := h.ocspIssued.Load(key); ok {
		return v.(bool), nil
	}
	der, err := h.DB.CertDER(ctx, certID)
	if err != nil {
		return false, err
	}
	c, err := pki.ParseCertificate(der)
	ok := err == nil && pki.CheckCertSignature(ca, c) == nil
	h.ocspIssued.Store(key, ok)
	return ok, nil
}

// SetOCSPMode sets what a CA's OCSP responder says of certificates it does
// not know, or turns it off (db.OCSPModes).
func (h *Handle) SetOCSPMode(ctx context.Context, caID int64, mode string) (err error) {
	defer h.failed(ctx, &err, "ocsp.mode", caID)
	if !slices.Contains(db.OCSPModes, mode) {
		return errors.New("unknown OCSP setting")
	}
	snap, err := h.Snapshot(ctx)
	if err != nil {
		return err
	}
	ca := findCert(snap, caID)
	if ca == nil || ca.Authority == nil {
		return errors.New("not a CA certificate")
	}
	if ca.Authority.OCSP == mode {
		return nil
	}
	err = h.DB.Write(ctx, func(tx *db.Tx) error {
		if err := tx.SetOCSPMode(ctx, caID, mode); err != nil {
			return err
		}
		return tx.Record(ctx, db.AuditEntry{Action: "ocsp.mode", ItemID: caID, Detail: ca.Authority.OCSP + " → " + mode,
			Data: map[string]any{"old": ca.Authority.OCSP, "new": mode}})
	})
	h.changed(ctx)
	return err
}

// resealOCSP seals the responders' keys with a new data key.
func resealOCSP(ctx context.Context, tx *db.Tx, old, nk *vault.Keyring) error {
	rs, err := tx.OCSPResponders(ctx)
	if err != nil {
		return err
	}
	for _, r := range rs {
		der, err := old.Open(r.Private, r.SPKI)
		if err != nil {
			return fmt.Errorf("OCSP responder %d: %w", r.ID, err)
		}
		blob, err := nk.Seal(der, r.SPKI)
		clear(der)
		if err != nil {
			return err
		}
		if err := tx.ResealOCSPResponder(ctx, r.ID, blob); err != nil {
			return err
		}
	}
	return nil
}
