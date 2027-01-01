package web

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/store"
	"github.com/mailsvb/openkca/internal/tmpl"
)

// reasonChoice is a revocation reason for select boxes.
type reasonChoice struct {
	Code int
	Name string // message key suffix
}

func reasonChoices() []reasonChoice {
	var out []reasonChoice
	for _, c := range pki.ReasonCodes {
		out = append(out, reasonChoice{c, pki.ReasonNames[c]})
	}
	return out
}

// blockedError is the message key for a refusal because of a blocked key.
func blockedError(e *store.BlockedKeyError) string {
	if e.CA {
		return "blocked.error.ca"
	}
	return "blocked.error.key"
}

func parseRevocation(r *http.Request) (store.Revocation, error) {
	var rv store.Revocation
	code, err := strconv.Atoi(r.PostFormValue("reason"))
	if err != nil || code < 0 || code >= len(pki.ReasonNames) || pki.ReasonNames[code] == "" {
		return rv, errors.New("invalid reason")
	}
	rv.Reason, rv.SameKey = code, r.PostFormValue("samekey") != ""
	if s := r.PostFormValue("invaldate"); s != "" {
		if rv.InvalDate, err = parseLocal(s); err != nil {
			return rv, err
		}
	}
	return rv, nil
}

func nowLocal() string { return time.Now().UTC().Format("2006-01-02T15:04") }

func (s *Server) revokeCert(w http.ResponseWriter, r *http.Request) {
	id, ok := itemID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	rv, err := parseRevocation(r)
	if err != nil {
		s.afterItem(w, r, id, "error=ca.error.revoke&dialog=revoke")
		return
	}
	if err := dbSession(r).Handle.Revoke(r.Context(), id, rv); err != nil {
		s.log.Warn("revoke failed", "id", id, "err", err)
		s.afterItem(w, r, id, "error=ca.error.revoke&dialog=revoke")
		return
	}
	s.log.Info("certificate revoked", "db", dbSession(r).DBName, "id", id, "reason", rv.Reason)
	s.afterItem(w, r, id, "notice=revoked")
}

func (s *Server) unrevokeCert(w http.ResponseWriter, r *http.Request) {
	id, ok := itemID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if err := dbSession(r).Handle.Unrevoke(r.Context(), id); err != nil {
		s.fail(w, r, err)
		return
	}
	s.afterItem(w, r, id, "notice=unrevoked")
}

func (s *Server) caProperties(w http.ResponseWriter, r *http.Request) {
	id, ok := itemID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	days, err1 := strconv.Atoi(r.PostFormValue("crldays"))
	tmpl, err2 := strconv.ParseInt(r.PostFormValue("template"), 10, 64)
	mode := r.PostFormValue("ocsp")
	if err1 != nil || err2 != nil || mode != "" && !slices.Contains(db.OCSPModes, mode) {
		s.afterItem(w, r, id, "error=ca.error.properties&dialog=caprops")
		return
	}
	if err := dbSession(r).Handle.SetCAProperties(r.Context(), id, days, tmpl); err != nil {
		s.afterItem(w, r, id, "error=ca.error.properties&dialog=caprops")
		return
	}
	if mode != "" {
		if err := dbSession(r).Handle.SetOCSPMode(r.Context(), id, mode); err != nil {
			s.afterItem(w, r, id, "error=ca.error.properties&dialog=caprops")
			return
		}
	}
	s.afterItem(w, r, id, "notice=saved")
}

// ocspResponder issues a new certificate that signs a CA's OCSP responses,
// by hand: a CA key with its own password needs that.
func (s *Server) ocspResponder(w http.ResponseWriter, r *http.Request) {
	snap, ca, ok := s.caFor(w, r)
	if !ok {
		return
	}
	ds := dbSession(r)
	keyTry, ok := s.tryKeyPassword(r, ds)
	if !ok {
		s.afterItem(w, r, ca.ID, "error=item.error.ratelimit")
		return
	}
	days := store.OCSPResponderDays
	if store.AutoCRLState(snap, ca) == store.AutoCRLOwnPass {
		days = store.OCSPManualResponderDays
	}
	err := ds.Handle.IssueOCSPResponder(r.Context(), ca.ID, days, ds.Keyring(), keyPasswords(r, snap))
	keyTry(err)
	switch {
	case errors.Is(err, store.ErrNeedKeyPassword), errors.Is(err, pki.ErrWrongPassword):
		s.afterItem(w, r, ca.ID, "error=item.error.keypass&dialog=ocsp")
		return
	case err != nil:
		s.log.Warn("issuing an OCSP responder certificate failed", "ca", ca.ID, "err", err)
		s.afterItem(w, r, ca.ID, "error=item.error.ocsp")
		return
	}
	s.log.Info("OCSP responder certificate issued", "db", ds.DBName, "ca", ca.ID)
	s.afterItem(w, r, ca.ID, "notice=ocspissued")
}

// ocspState is a CA's OCSP status for display: ca.ocsp.<state>.
func (s *Server) ocspState(dbName string, snap *db.Snapshot, ca *db.Cert) string {
	st := store.OCSPStatusOf(snap, ca, time.Now())
	if st.Answers() || st == store.OCSPOwnPass {
		switch {
		case !s.store.OCSP:
			return "nolistener"
		case !s.store.ServesOCSP(dbName):
			return "nobg"
		}
	}
	return string(st)
}

// caFor loads a CA certificate for the CA pages.
func (s *Server) caFor(w http.ResponseWriter, r *http.Request) (*db.Snapshot, *db.Cert, bool) {
	id, ok := itemID(r)
	if !ok {
		http.NotFound(w, r)
		return nil, nil, false
	}
	snap, err := dbSession(r).Handle.Snapshot(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return nil, nil, false
	}
	for _, c := range snap.Certs {
		if c.ID == id && c.CA {
			return snap, c, true
		}
	}
	http.NotFound(w, r)
	return nil, nil, false
}

type revRow struct {
	db.Revocation
	Cert       link
	Reason     string
	InvalLocal string
	Status     string // rev.status.<on|unknown|aged>
}

func (s *Server) revocationsPage(w http.ResponseWriter, r *http.Request) {
	snap, ca, ok := s.caFor(w, r)
	if !ok {
		return
	}
	bySerial := map[string]link{}
	for _, c := range snap.Certs {
		if c.IssuerID == ca.ID && c.ID != ca.ID {
			bySerial[c.Serial] = link{c.ID, c.Name}
		}
	}
	var rows []revRow
	now := time.Now()
	for _, rv := range snap.Revocations {
		if rv.CAID != ca.ID {
			continue
		}
		row := revRow{Revocation: *rv, Cert: bySerial[rv.Serial], Status: "rev.status.on"}
		switch {
		case rv.Expires.IsZero():
			row.Status = "rev.status.unknown"
		case !rv.OnCRL(now):
			row.Status = "rev.status.aged"
		}
		if rv.ReasonBit >= 0 && rv.ReasonBit < len(pki.ReasonNames) {
			row.Reason = pki.ReasonNames[rv.ReasonBit]
		}
		if !rv.InvalDate.IsZero() && rv.InvalDate.Year() < 9999 {
			row.InvalLocal = rv.InvalDate.UTC().Format("2006-01-02T15:04")
		}
		rows = append(rows, row)
	}
	p := &page{Title: "rev.title", Tab: "certs", Data: map[string]any{"CA": ca, "Rows": rows,
		"Reasons": reasonChoices(), "Now": nowLocal()}}
	switch r.URL.Query().Get("notice") {
	case "saved":
		p.Notice = "item.notice.saved"
	}
	if e := r.URL.Query().Get("error"); e == "rev.error.input" || e == "rev.error.unknown" {
		p.Error = e
	}
	s.render(w, r, http.StatusOK, "revocations", p)
}

func (s *Server) revocationsSubmit(w http.ResponseWriter, r *http.Request) {
	_, ca, ok := s.caFor(w, r)
	if !ok {
		return
	}
	h := dbSession(r).Handle
	back := dbPath(dbSession(r).DBName) + "item/" + strconv.FormatInt(ca.ID, 10) + "/revocations"
	serial := r.PostFormValue("serial")
	var err error
	switch r.PostFormValue("action") {
	case "delete":
		err = h.DeleteRevocation(r.Context(), ca.ID, serial)
	default:
		var rv store.Revocation
		if rv, err = parseRevocation(r); err == nil {
			err = h.SetRevocation(r.Context(), ca.ID, serial, rv)
		}
	}
	if err != nil {
		s.log.Warn("revocation change failed", "ca", ca.ID, "err", err)
		key := "rev.error.input"
		if errors.Is(err, db.ErrUnknownCert) {
			key = "rev.error.unknown"
		}
		http.Redirect(w, r, back+"?error="+key, http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, back+"?notice=saved", http.StatusSeeOther)
}

func (s *Server) crlPage(w http.ResponseWriter, r *http.Request) {
	snap, ca, ok := s.caFor(w, r)
	if !ok {
		return
	}
	o := store.DefaultCRLOptions(snap, ca)
	s.renderCRL(w, r, http.StatusOK, snap, ca, o, "")
}

func (s *Server) renderCRL(w http.ResponseWriter, r *http.Request, status int, snap *db.Snapshot, ca *db.Cert, o store.CRLOptions, errKey string) {
	hasSAN := false
	for _, e := range pki.DescribeCert(ca.DER).Extensions {
		hasSAN = hasSAN || e.OID == "2.5.29.17"
	}
	var keyOwn bool
	for _, k := range snap.Keys {
		if k.ID == ca.KeyID {
			keyOwn = k.Protection == db.ProtPassword
		}
	}
	n, now := 0, time.Now()
	for _, rv := range snap.Revocations {
		if rv.CAID == ca.ID && rv.OnCRL(now) {
			n++
		}
	}
	s.render(w, r, status, "crl", &page{Title: "crlgen.title", Tab: "certs", Error: errKey, Data: map[string]any{
		"CA": ca, "O": o, "Hashes": pki.HashChoices, "HasSAN": hasSAN, "KeyOwn": keyOwn, "Count": n,
		"This": o.ThisUpdate.UTC().Format("2006-01-02T15:04"), "Next": o.NextUpdate.UTC().Format("2006-01-02T15:04"),
	}})
}

// crlNow signs a new CRL with the CA's defaults (one click on the CA page).
func (s *Server) crlNow(w http.ResponseWriter, r *http.Request) {
	snap, ca, ok := s.caFor(w, r)
	if !ok {
		return
	}
	ds := dbSession(r)
	keyTry, ok := s.tryKeyPassword(r, ds)
	if !ok {
		s.afterItem(w, r, ca.ID, "error=item.error.ratelimit")
		return
	}
	_, err := ds.Handle.SignCRLNow(r.Context(), ca.ID, ds.Keyring(), keyPasswords(r, snap))
	keyTry(err)
	switch {
	case errors.Is(err, store.ErrNeedKeyPassword), errors.Is(err, pki.ErrWrongPassword):
		s.afterItem(w, r, ca.ID, "error=item.error.keypass&dialog=crlnow")
		return
	case err != nil:
		s.log.Warn("CRL signing failed", "ca", ca.ID, "err", err)
		s.afterItem(w, r, ca.ID, "error=item.error.crl")
		return
	}
	s.log.Info("CRL signed", "db", ds.DBName, "ca", ca.ID)
	s.afterItem(w, r, ca.ID, "notice=crlsigned")
}

func (s *Server) crlSubmit(w http.ResponseWriter, r *http.Request) {
	snap, ca, ok := s.caFor(w, r)
	if !ok {
		return
	}
	g := r.PostFormValue
	o := store.CRLOptions{Name: g("name"), Hash: g("hash"), SetNumber: g("setnumber") != "",
		WithReason: g("withreason") != "", AuthKeyID: g("authkeyid") != "", IssuerAlt: g("issueralt") != ""}
	var err error
	o.Number, _ = strconv.ParseInt(g("number"), 10, 64)
	if o.ThisUpdate, err = parseLocal(g("thisupdate")); err == nil {
		o.NextUpdate, err = parseLocal(g("nextupdate"))
	}
	if err != nil {
		s.renderCRL(w, r, http.StatusUnprocessableEntity, snap, ca, o, "crlgen.error.input")
		return
	}
	ds := dbSession(r)
	kr := ds.Keyring()
	id, err := ds.Handle.GenerateCRL(r.Context(), ca.ID, o, kr, keyPasswords(r, snap))
	switch {
	case errors.Is(err, store.ErrNeedKeyPassword):
		s.renderCRL(w, r, http.StatusUnprocessableEntity, snap, ca, o, "editor.error.keypass")
		return
	case err != nil:
		s.log.Warn("CRL generation failed", "ca", ca.ID, "err", err)
		s.renderCRL(w, r, http.StatusUnprocessableEntity, snap, ca, o, "crlgen.error.input")
		return
	}
	s.log.Info("CRL generated", "db", ds.DBName, "ca", ca.ID, "crl", id)
	s.toItem(w, r, id, "notice=created")
}

func (s *Server) renewPage(w http.ResponseWriter, r *http.Request) {
	id, ok := itemID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	snap, err := dbSession(r).Handle.Snapshot(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var c *db.Cert
	for _, x := range snap.Certs {
		if x.ID == id {
			c = x
		}
	}
	if c == nil {
		http.NotFound(w, r)
		return
	}
	info := pki.DescribeCert(c.DER)
	now := time.Now().UTC()
	n, unit := tmpl.PeriodOf(info.NotBefore, info.NotAfter)
	_, until := tmpl.Validity{N: n, Unit: unit}.Span(now)
	s.render(w, r, http.StatusOK, "renew", &page{Title: "renew.title", Tab: "certs", Error: r.URL.Query().Get("error"), Data: map[string]any{
		"C": c, "Self": c.IssuerID == c.ID, "Reasons": reasonChoices(), "Now": nowLocal(),
		"NotBefore": now.Format("2006-01-02T15:04"), "NotAfter": until.Format("2006-01-02T15:04"),
		"NoExpiry": info.NoExpiry, "Published": s.published() && c.IssuerID != c.ID && c.IssuerID != 0,
		"OCSP": len(s.store.OCSPURLs()) > 0, "AnswersOCSP": c.IssuerID != 0 && s.answersOCSP(dbSession(r).DBName, snap, c.IssuerID),
	}})
}

func (s *Server) renewSubmit(w http.ResponseWriter, r *http.Request) {
	id, ok := itemID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	ds := dbSession(r)
	g := r.PostFormValue
	o := store.RenewOptions{NoExpiry: g("noexpiry") != "", KeepSerial: g("keepserial") != "", Replace: g("replace") != "",
		PubCDP: g("pubcdp") != "", PubAIA: g("pubaia") != "", PubOCSP: g("pubocsp") != ""}
	var err error
	if o.NotBefore, err = parseLocal(g("notbefore")); err == nil {
		o.NotAfter, err = parseLocal(g("notafter"))
	}
	if err == nil && g("revoke") != "" {
		var rv store.Revocation
		if rv, err = parseRevocation(r); err == nil {
			o.Revoke = &rv
		}
	}
	back := dbPath(ds.DBName) + "item/" + strconv.FormatInt(id, 10) + "/renew?error="
	if err != nil {
		http.Redirect(w, r, back+"renew.error.input", http.StatusSeeOther)
		return
	}
	snap, _ := ds.Handle.Snapshot(r.Context())
	kr := ds.Keyring()
	var blocked *store.BlockedKeyError
	nid, err := ds.Handle.Renew(r.Context(), id, o, kr, keyPasswords(r, snap))
	switch {
	case errors.Is(err, store.ErrNeedKeyPassword):
		http.Redirect(w, r, back+"editor.error.keypass", http.StatusSeeOther)
		return
	case errors.As(err, &blocked):
		http.Redirect(w, r, back+blockedError(blocked), http.StatusSeeOther)
		return
	case err != nil:
		s.log.Warn("renewal failed", "id", id, "err", err)
		http.Redirect(w, r, back+"renew.error.input", http.StatusSeeOther)
		return
	}
	s.log.Info("certificate renewed", "db", ds.DBName, "old", id, "new", nid)
	s.toItem(w, r, nid, "notice=created")
}
