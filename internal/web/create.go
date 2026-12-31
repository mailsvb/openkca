package web

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/store"
	"github.com/mailsvb/openkca/internal/tmpl"
)

var (
	oidSKI = asn1.ObjectIdentifier{2, 5, 29, 14}
	oidAKI = asn1.ObjectIdentifier{2, 5, 29, 35}
)

// purposeCard is one choice of the "New" page.
type purposeCard struct {
	ID      string // profile ID; "" for a template
	Title   string // message key, or the template's name
	Help    string // message key
	Summary string
	Href    string
	Off     string // message key why it cannot be used yet; "" when it can
}

// purposePage lets the user start from what the certificate or key is
// for: built-in profiles, the database's templates, the full editor.
// Query parameters signer and req (from a CA's or a request's page)
// carry over to the form.
func (s *Server) purposePage(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	snap, err := ds.Handle.Snapshot(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	pr := s.printer(r)
	carry := url.Values{}
	for _, k := range []string{"signer", "req"} {
		if v := r.URL.Query().Get(k); v != "" {
			if _, err := strconv.ParseInt(v, 10, 64); err == nil {
				carry.Set(k, v)
			}
		}
	}
	query := ""
	if len(carry) > 0 {
		query = "?" + carry.Encode()
	}
	base := dbPath(ds.DBName)
	groups := map[string][]purposeCard{}
	canSignCA := len(caSigners(snap)) > 0
	for _, p := range profiles {
		c := purposeCard{ID: p.ID, Title: "profile." + p.ID, Help: "profile." + p.ID + ".help", Summary: p.summary(pr.T, snap.Settings)}
		switch {
		case p.Link != "":
			c.Href = base + p.Link
		case p.Issuer == "self" && len(carry) > 0:
			continue // a root CA is neither issued by another CA nor made from a request
		case p.Issuer == "ca" && !canSignCA:
			c.Off = "purpose.needca"
		default:
			c.Href = base + "create/" + p.ID + query
		}
		groups[p.Group] = append(groups[p.Group], c)
	}
	var templates []purposeCard
	for _, t := range snap.Templates {
		v := url.Values{"template": {strconv.FormatInt(t.ID, 10)}}
		for k := range carry {
			v.Set(k, carry.Get(k))
		}
		templates = append(templates, purposeCard{Title: t.Name, Summary: t.Comment, Href: base + "new/cert?" + v.Encode()})
	}
	// Back leads to the CA or request the chooser was opened from, else to
	// the certificates.
	back, backT := base+"certs", "nav.backto.certs"
	for _, k := range []string{"signer", "req"} {
		if v := carry.Get(k); v != "" {
			back, backT = base+"item/"+v, "nav.backtoitem"
		}
	}
	manual := purposeCard{ID: "manual", Title: "purpose.manual", Help: "purpose.manual.help", Href: base + "new/cert" + query}
	s.render(w, r, http.StatusOK, "purpose", &page{Title: "purpose.title", Tab: "certs", Data: map[string]any{
		"CA": groups["ca"], "Cert": groups["cert"], "Templates": templates, "Manual": manual,
		"Back": back, "BackT": backT, "Carry": len(carry) > 0}})
}

// quickForm is the short form of a profile.
type quickForm struct {
	Profile        *profile
	Hosts          string
	CN, Email      string
	Org, Country   string
	Issuer         string // "self" or a CA's item ID
	Validity       string // e.g. "397d"
	KeyMode        string // "new", "existing" or "request"
	NewKey         string
	KeyID, FromReq int64
	NeedPass       bool
	PubCDP, PubAIA bool // the issuer's published CRL and certificate
	PubOCSP        bool // OpenKCA's OCSP responder
}

func parseQuick(r *http.Request, p *profile, snap *db.Snapshot) *quickForm {
	g := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	q := &quickForm{Profile: p, Hosts: g("hosts"), CN: g("cn"), Email: g("email"), Org: g("org"), Country: g("country"),
		Issuer: g("issuer"), Validity: g("validity"), KeyMode: g("keymode"), NewKey: g("newkey")}
	q.KeyID, _ = strconv.ParseInt(g("keyid"), 10, 64)
	q.FromReq, _ = strconv.ParseInt(g("fromreq"), 10, 64)
	q.PubCDP, q.PubAIA, q.PubOCSP = g("pubcdp") != "", g("pubaia") != "", g("pubocsp") != ""
	q.normalize(snap)
	return q
}

// normalize keeps the form to what the profile offers: its lifetimes, the
// database's default keys, and key sources that exist.
func (q *quickForm) normalize(snap *db.Snapshot) {
	p := q.Profile
	if p.Issuer == "self" {
		q.Issuer = "self"
	}
	if !slices.ContainsFunc(p.Validity, func(v validity) bool { return v.String() == q.Validity }) {
		q.Validity = p.defaultValidity().String()
	}
	if !offeredKey(q.NewKey) {
		q.NewKey = p.newKey(snap.Settings)
	}
	ch := choices(snap)
	switch {
	case q.KeyMode == "existing" && len(ch.Keys) > 0:
	case q.KeyMode == "request" && len(ch.Requests) > 0 && p.Issuer != "self":
	default:
		q.KeyMode = "new"
	}
}

// signers are the CAs that may issue the profile's certificates: for an
// intermediate CA only those whose path length allows another CA.
func (q *quickForm) signers(snap *db.Snapshot) []choice {
	if q.Profile.Issuer == "ca" {
		return caSigners(snap)
	}
	return choices(snap).Signers
}

// splitHosts reads host names and IP addresses separated by lines, commas
// or spaces.
func splitHosts(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\r' || r == '\t' })
}

// keyAlgorithm is the key type the profile's extensions depend on.
func (q *quickForm) keyAlgorithm(snap *db.Snapshot) string {
	fromReq := int64(0)
	if q.KeyMode == "request" {
		fromReq = q.FromReq
	}
	return keyAlgorithmOf(snap, q.KeyMode == "existing", q.KeyID, fromReq, q.NewKey)
}

// editor turns the short form into the editor's form. With strict set it
// also checks that the profile's fields are filled; the message key of
// the first problem is returned.
func (q *quickForm) editor(snap *db.Snapshot, strict bool) (*editorForm, string) {
	p := q.Profile
	f := defaultEditor("cert", snap)
	f.Profile = p.ID
	f.NewKey = q.NewKey
	f.Signer = q.Issuer
	v, _ := parseValidity(q.Validity)
	f.ValidN, f.ValidUnit = v.N, v.Unit
	f.Ext = p.ext(q.keyAlgorithm(snap))
	f.Ext.PubCDP, f.Ext.PubAIA, f.Ext.PubOCSP = q.PubCDP, q.PubAIA, q.PubOCSP
	switch q.KeyMode {
	case "existing":
		f.KeyMode, f.KeyID = "existing", q.KeyID
	case "request":
		f.FromReq, f.ReqSubject, f.CopyReqExt = q.FromReq, false, false
	}
	problem := ""
	if strict {
		problem = q.check(snap)
	}
	cn := q.CN
	var san []string
	if p.has(fieldHosts) {
		for i, h := range splitHosts(q.Hosts) {
			if i == 0 {
				cn = h
			}
			if net.ParseIP(h) != nil {
				san = append(san, "IP:"+h)
			} else {
				san = append(san, "DNS:"+h)
			}
		}
	}
	if p.has(fieldEmail) && q.Email != "" {
		san = append(san, "email:"+q.Email)
		if cn == "" {
			cn = q.Email
		}
	}
	f.Ext.SubAltName = strings.Join(san, ", ")
	var attrs []pki.DNAttr
	if p.has(fieldOrg) {
		if q.Country != "" {
			attrs = append(attrs, pki.DNAttr{Name: "C", Value: strings.ToUpper(q.Country)})
		}
		if q.Org != "" {
			attrs = append(attrs, pki.DNAttr{Name: "O", Value: q.Org})
		}
	}
	if cn != "" {
		attrs = append(attrs, pki.DNAttr{Name: "CN", Value: cn})
	}
	f.fillSubject(attrs)
	f.Name = cn
	return f, problem
}

func (q *quickForm) check(snap *db.Snapshot) string {
	p := q.Profile
	if p.has(fieldHosts) && len(splitHosts(q.Hosts)) == 0 {
		return "profile.error.hosts"
	}
	if p.has(fieldEmail) && q.Email != "" && (!strings.Contains(q.Email, "@") || strings.ContainsAny(q.Email, " ,;")) {
		return "profile.error.email"
	}
	if p.ID == "smime" && q.Email == "" {
		return "profile.error.email"
	}
	if p.has(fieldCN) && q.CN == "" && !(p.has(fieldEmail) && q.Email != "") {
		return "profile.error.cn"
	}
	if len(q.Country) != 0 && len(q.Country) != 2 {
		return "profile.error.country"
	}
	if q.Issuer != "self" || p.Issuer == "ca" {
		id, _ := strconv.ParseInt(q.Issuer, 10, 64)
		if !slices.ContainsFunc(q.signers(snap), func(c choice) bool { return c.ID == id }) {
			return "profile.error.issuer"
		}
	}
	if q.KeyMode == "existing" && q.KeyID == 0 || q.KeyMode == "request" && q.FromReq == 0 {
		return "profile.error.key"
	}
	return ""
}

func isSigner(snap *db.Snapshot, id int64) bool {
	for _, c := range choices(snap).Signers {
		if c.ID == id {
			return true
		}
	}
	return false
}

// certSummary describes the certificate a form would create, for the
// confirmation before it is created.
type certSummary struct {
	Err                 string
	Icon                string // profile ID, or "manual"
	Title               string // the common name, else the name
	Subject             string
	Issuer              string // "" when self-signed
	Key, Signature      string
	Serial              string
	NotBefore, NotAfter string
	Duration            string
	Exts                []pki.Extension
	Warnings            []string
}

// certSummary describes what the editor form would create.
func (s *Server) certSummary(r *http.Request, snap *db.Snapshot, f *editorForm) *certSummary {
	pr := s.printer(r)
	ds := dbSession(r)
	out := &certSummary{Icon: "manual", Title: f.Name}
	if p := profileByID(f.Profile); p != nil {
		out.Icon = p.ID
	}
	params, err := f.params()
	if err != nil {
		out.Err = err.Error()
		return out
	}
	exts, subject, err := ds.Handle.Preview(r.Context(), params)
	if err != nil {
		out.Err = err.Error()
		return out
	}
	out.Subject = pki.FormatName(subject)
	if cn := pki.CommonName(subject); cn != "" {
		out.Title = cn
	}
	if out.Title == "" {
		out.Title = out.Subject
	}

	// the key, and the key that signs
	var subjectSPKI []byte
	switch {
	case f.KeyMode == "existing":
		for _, k := range snap.Keys {
			if k.ID == f.KeyID {
				subjectSPKI = k.Public
				out.Key = pr.T("summary.key.existing", k.Name, describeKey(k.Public))
			}
		}
	case f.Kind == "cert" && f.FromReq != 0:
		for _, rq := range snap.Requests {
			if rq.ID == f.FromReq {
				if req, err := pki.ParseCertificateRequest(rq.DER); err == nil {
					subjectSPKI = req.RawSubjectPublicKeyInfo
					out.Key = pr.T("summary.key.request", rq.Name, describeKey(subjectSPKI))
				}
			}
		}
	default:
		out.Key = pr.T("summary.key.new", keyLabel(f.NewKey))
	}
	var signerSPKI []byte
	var signerCert *db.Cert
	if id, err := strconv.ParseInt(f.Signer, 10, 64); err == nil {
		for _, c := range snap.Certs {
			if c.ID == id {
				signerCert, out.Issuer = c, c.Name
				for _, k := range snap.Keys {
					if k.ID == c.KeyID {
						signerSPKI = k.Public
					}
				}
			}
		}
	} else {
		signerSPKI = subjectSPKI
	}
	out.Signature = s.signatureText(r, f.Hash, signerSPKI, f.NewKey)
	out.Serial = pr.T("summary.serial.random", store.SerialLen(snap))
	nb, na := params.NotBefore.UTC(), params.NotAfter.UTC()
	out.NotBefore = nb.Format("2006-01-02 15:04")
	if f.NoExpiry {
		out.NotAfter, out.Duration = "—", pr.T("cert.noexpiry")
	} else {
		out.NotAfter = na.Format("2006-01-02 15:04")
		out.Duration = durationText(pr.T, nb, na)
	}
	for _, e := range exts {
		if !e.Id.Equal(oidSKI) && !e.Id.Equal(oidAKI) { // key identifiers: always there, never interesting
			out.Exts = append(out.Exts, pki.DecodeExtensions([]pkix.Extension{e})...)
		}
	}
	if f.Profile == "tls-server" && !f.NoExpiry && na.Sub(nb) > 825*24*time.Hour {
		out.Warnings = append(out.Warnings, pr.T("summary.warn.apple"))
	}
	if signerCert != nil {
		if info := pki.DescribeCert(signerCert.DER); !info.NoExpiry && (f.NoExpiry || info.NotAfter.Before(na)) {
			out.Warnings = append(out.Warnings, pr.T("summary.warn.outlives", info.NotAfter.UTC().Format("2006-01-02")))
		}
		if f.Ext.PubOCSP && !s.answersOCSP(dbSession(r).DBName, snap, signerCert.ID) {
			out.Warnings = append(out.Warnings, pr.T("summary.warn.ocsp"))
		}
	}
	return out
}

// durationText names the time between two instants in whole years, days or,
// if it is short, hours.
func durationText(t func(string, ...any) string, from, to time.Time) string {
	days, unit := tmpl.PeriodOf(from, to)
	switch {
	case unit == tmpl.Hours:
		return validityText(t, validity{days, "h"})
	case days >= 365 && days%365 == 0:
		return validityText(t, validity{days / 365, "y"})
	case days >= 365 && to.Equal(from.AddDate(days/365, 0, 0)):
		return validityText(t, validity{days / 365, "y"})
	}
	return validityText(t, validity{days, "d"})
}

func describeKey(spki []byte) string { return keyInfoText(pki.DescribePublicKey(spki)) }

// keyInfoText names a public key briefly, e.g. "ECDSA P-256" or "RSA 3072".
func keyInfoText(info pki.PublicKeyInfo) string {
	switch info.Algorithm {
	case "EC":
		curve := info.Curve // e.g. "prime256v1 (P-256)"
		if _, short, ok := strings.Cut(curve, "("); ok {
			curve = strings.TrimSuffix(short, ")")
		}
		return "ECDSA " + curve
	case "RSA", "RSA-PSS":
		return fmt.Sprintf("%s %d", info.Algorithm, info.Bits)
	}
	return info.Algorithm
}

// signatureText names the signature algorithm a hash choice gives with
// the signer's key (spki; nil: a key still to be generated).
func (s *Server) signatureText(r *http.Request, hash string, spki []byte, newKey string) string {
	pr := s.printer(r)
	alg, auto := "", ""
	if spki != nil {
		alg = pki.DescribePublicKey(spki).Algorithm
		auto = pki.AutoHashName(spki)
	} else if spec, err := parseKeyChoice(newKey); err == nil {
		alg = spec.Type
		auto = pki.AutoHashNameForSpec(*spec)
	}
	switch alg {
	case "EC":
		alg = "ECDSA"
	case "":
		alg = "?"
	}
	if hash != pki.HashAuto {
		return pr.T("summary.signature.with", alg, pr.T("hash."+hash))
	}
	if auto == "" {
		return pr.T("summary.signature.own", alg)
	}
	return pr.T("summary.signature.auto", alg, pr.T("hash."+auto))
}

func (s *Server) profileFor(w http.ResponseWriter, r *http.Request) *profile {
	p := profileByID(r.PathValue("profile"))
	if p == nil || p.Link != "" {
		http.NotFound(w, r)
		return nil
	}
	return p
}

// profilePage is the short form of a profile.
func (s *Server) profilePage(w http.ResponseWriter, r *http.Request) {
	p := s.profileFor(w, r)
	if p == nil {
		return
	}
	snap, err := dbSession(r).Handle.Snapshot(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	q := &quickForm{Profile: p, Issuer: "self", PubCDP: s.published(), PubAIA: s.published()}
	query := r.URL.Query()
	signers := q.signers(snap)
	if sg := query.Get("signer"); sg != "" && slices.ContainsFunc(signers, func(c choice) bool { return c.ID == atoi64(sg) }) {
		q.Issuer = sg
	} else if p.Issuer != "self" && len(signers) > 0 {
		// the newest CA that can sign, as most certificates come from it
		q.Issuer = strconv.FormatInt(signers[len(signers)-1].ID, 10)
	}
	if id := atoi64(query.Get("req")); id != 0 {
		for _, rq := range snap.Requests {
			if rq.ID == id {
				q.KeyMode, q.FromReq = "request", id
				if req, err := pki.ParseCertificateRequest(rq.DER); err == nil {
					q.fromRequest(req.Subject.CommonName, req.DNSNames, req.IPAddresses, req.EmailAddresses)
				}
			}
		}
	}
	q.PubOCSP = s.answersOCSP(dbSession(r).DBName, snap, atoi64(q.Issuer))
	q.normalize(snap)
	s.renderQuick(w, r, http.StatusOK, snap, q, nil, "")
}

func atoi64(s string) int64 {
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}

// fromRequest fills the profile's fields from a CSR.
func (q *quickForm) fromRequest(cn string, dns []string, ips []net.IP, emails []string) {
	hosts := []string{}
	if cn != "" && q.Profile.has(fieldHosts) && !strings.Contains(cn, " ") {
		hosts = append(hosts, cn)
	}
	for _, d := range dns {
		if d != cn {
			hosts = append(hosts, d)
		}
	}
	for _, ip := range ips {
		hosts = append(hosts, ip.String())
	}
	q.Hosts = strings.Join(hosts, "\n")
	q.CN = cn
	if len(emails) > 0 {
		q.Email = emails[0]
	}
}

// chooserBack is the Create certificate chooser, with the CA or request a
// form was opened for, so that going back keeps it preselected.
func chooserBack(r *http.Request, dbName string) string {
	carry := url.Values{}
	for _, k := range []string{"signer", "req"} {
		if v := r.URL.Query().Get(k); v != "" {
			if _, err := strconv.ParseInt(v, 10, 64); err == nil {
				carry.Set(k, v)
			}
		}
	}
	back := dbPath(dbName) + "new"
	if len(carry) > 0 {
		back += "?" + carry.Encode()
	}
	return back
}

func (s *Server) renderQuick(w http.ResponseWriter, r *http.Request, status int, snap *db.Snapshot, q *quickForm, confirm *certSummary, errKey string, errArgs ...any) {
	ds := dbSession(r)
	var vals []map[string]string
	pr := s.printer(r)
	for _, v := range q.Profile.Validity {
		vals = append(vals, map[string]string{"Value": v.String(), "Label": validityText(pr.T, v)})
	}
	pg := &page{Title: "profile." + q.Profile.ID, Tab: "certs", Error: errKey, Data: map[string]any{
		"Q": q, "C": choices(snap), "Signers": q.signers(snap), "Validities": vals,
		"Picker": newKeyPicker("newkey", q.NewKey, snap.Settings, store.Expert(snap)),
		"Hosts":  q.Profile.has(fieldHosts), "CN": q.Profile.has(fieldCN), "Email": q.Profile.has(fieldEmail),
		"Org": q.Profile.has(fieldOrg), "SelfOnly": q.Profile.Issuer == "self", "CAOnly": q.Profile.Issuer == "ca",
		"Published": s.published(), "OCSP": len(s.store.OCSPURLs()) > 0, "Back": chooserBack(r, ds.DBName),
		"Confirm": confirm, "ConfirmForm": "quick",
	}}
	if len(errArgs) > 0 {
		pg.ErrorArg = fmt.Sprint(errArgs[0])
	}
	s.render(w, r, status, "profile", pg)
}

// profileSubmit opens the full editor with the form's values, shows what
// would be created for confirmation, or creates the certificate.
func (s *Server) profileSubmit(w http.ResponseWriter, r *http.Request) {
	p := s.profileFor(w, r)
	if p == nil {
		return
	}
	snap, err := dbSession(r).Handle.Snapshot(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	q := parseQuick(r, p, snap)
	action := r.PostFormValue("action")
	if action == "editor" {
		f, _ := q.editor(snap, false)
		s.renderEditor(w, r, http.StatusOK, f, snap, "")
		return
	}
	f, problem := q.editor(snap, true)
	if problem != "" {
		s.renderQuick(w, r, http.StatusUnprocessableEntity, snap, q, nil, problem)
		return
	}
	f.NotBefore = time.Now().UTC().Format("2006-01-02T15:04")
	if action == "review" {
		s.renderQuick(w, r, http.StatusOK, snap, q, s.certSummary(r, snap, f), "")
		return
	}
	s.issue(w, r, snap, f, func(errKey string, args ...any) {
		q.NeedPass = errKey == "editor.error.keypass"
		s.renderQuick(w, r, http.StatusUnprocessableEntity, snap, q, nil, errKey, args...)
	})
}
