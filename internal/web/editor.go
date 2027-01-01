package web

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/session"
	"github.com/mailsvb/openkca/internal/store"
	"github.com/mailsvb/openkca/internal/tmpl"
)

// subjectKeys are the subject attributes the subject rows offer.
var subjectKeys = []string{"C", "ST", "L", "O", "OU", "CN", "emailAddress", "serialNumber", "title", "GN", "SN",
	"initials", "pseudonym", "street", "postalCode", "DC", "UID", "description", "businessCategory", "dnQualifier"}

// maxSubjectRows bounds the subject rows read from a form.
const maxSubjectRows = 64

// editorForm is the state of the certificate/request editor.
type editorForm struct {
	Kind       string // "cert" or "request"
	Name       string
	Comment    string
	Subject    []pki.DNAttr // subject rows, in order
	KeyMode    string       // "new", "existing" or "request"
	KeyID      int64
	NewKey     string
	Signer     string // "self" or CA item id
	FromReq    int64
	ReqSubject bool
	CopyReqExt bool
	Hash       string
	NotBefore  string // datetime-local, UTC
	ValidN     int
	ValidUnit  string // "h", "d", "m", "y"
	NotAfter   string // optional explicit end
	Midnight   bool
	NoExpiry   bool
	Ext        pki.ExtSpec
	Source     int
	ID         int64  // template being edited
	TemplateID int64  // template selected for "apply"
	Profile    string // built-in profile the form started from

	confirm *certSummary // shown for confirmation before creating
}

func defaultEditor(kind string, snap *db.Snapshot) *editorForm {
	f := &editorForm{Kind: kind, KeyMode: "new", NewKey: certKeys.preselected(snap.Settings), Signer: "self", Hash: store.Hash(snap),
		NotBefore: time.Now().UTC().Format("2006-01-02T15:04"), ValidN: 365, ValidUnit: "d",
		ReqSubject: true, CopyReqExt: true, Ext: pki.ExtSpec{SubKey: true, AuthKey: true}}
	return f
}

// fillSubject replaces the subject rows.
func (f *editorForm) fillSubject(attrs []pki.DNAttr) {
	f.Subject = append([]pki.DNAttr(nil), attrs...)
}

func (f *editorForm) subject() []pki.DNAttr {
	var out []pki.DNAttr
	for _, a := range f.Subject {
		if a.Name != "" && strings.TrimSpace(a.Value) != "" {
			out = append(out, a)
		}
	}
	return out
}

// subjectRows is the data of the "subjectrows" template: the rows
// entered, then an empty one to add the next (CN while there is none), and
// the attributes a row may name.
type subjectRows struct {
	Rows []pki.DNAttr
	Keys []string
}

func newSubjectRows(attrs []pki.DNAttr, keys []string) subjectRows {
	rows := append([]pki.DNAttr(nil), attrs...)
	next := pki.DNAttr{}
	if len(rows) == 0 {
		next.Name = "CN"
	}
	sr := subjectRows{Rows: append(rows, next), Keys: keys}
	for _, a := range attrs { // keep names a template brings that the list lacks
		if a.Name != "" && !slices.Contains(sr.Keys, a.Name) {
			sr.Keys = append(sr.Keys, a.Name)
		}
	}
	return sr
}

// parseSubjectRows reads the rows subj.N.key / subj.N.val; rows without
// a value are dropped.
func parseSubjectRows(r *http.Request) []pki.DNAttr {
	var out []pki.DNAttr
	for i := 0; i < maxSubjectRows; i++ {
		k := strings.TrimSpace(r.PostFormValue("subj." + strconv.Itoa(i) + ".key"))
		v := strings.TrimSpace(r.PostFormValue("subj." + strconv.Itoa(i) + ".val"))
		if k != "" && v != "" {
			out = append(out, pki.DNAttr{Name: k, Value: v})
		}
	}
	return out
}

// sanTypes are the name types a SAN row offers, with an example value
// each (the value field's placeholder).
var sanTypes = []sanType{{"DNS", "www.example.org"}, {"IP", "192.0.2.1"}, {"email", "user@example.org"},
	{"URI", "https://example.org/"}, {"RID", "1.2.3.4"}, {"UPN", "user@example.org"}, {"otherName", "1.2.3.4;UTF8:value"}}

type sanType struct{ Name, Example string }

// maxSANRows bounds the SAN rows read from a form.
const maxSANRows = 64

// sanRows is the data of the "sanrows" template: the subject alternative
// names as rows of type and value, then an empty one for the next name
// (of the last row's type), and the switches that copy the common name
// and the e-mail address of the subject.
type sanRows struct {
	Rows      []pki.DNAttr // Name is the type, e.g. "DNS"
	Types     []sanType
	CopyCN    bool
	CopyEmail bool
	// SANToCN is set for a connector: its switch that copies the first SAN
	// to an empty common name, shown with the others.
	SANToCN *bool
}

// newSANRows splits an OpenSSL name list ("DNS:copycn, IP:192.0.2.1")
// into rows.
func newSANRows(list string) sanRows {
	sr := sanRows{Types: sanTypes}
	for _, item := range splitList(list) {
		switch strings.ToLower(strings.ReplaceAll(item, " ", "")) {
		case "dns:copycn":
			sr.CopyCN = true
			continue
		case "email:copy", "email:move":
			sr.CopyEmail = true
			continue
		}
		typ, val, ok := strings.Cut(item, ":")
		if !ok { // no type: kept as it is, building reports it
			typ, val = "", item
		}
		typ, val = strings.TrimSpace(typ), strings.TrimSpace(val)
		known := false
		for _, t := range sanTypes {
			if strings.EqualFold(t.Name, typ) {
				typ, known = t.Name, true
			}
		}
		if !known && typ != "" && !slices.ContainsFunc(sr.Types, func(t sanType) bool { return t.Name == typ }) {
			sr.Types = append(slices.Clip(sr.Types), sanType{Name: typ})
		}
		sr.Rows = append(sr.Rows, pki.DNAttr{Name: typ, Value: val})
	}
	next := "DNS"
	if n := len(sr.Rows); n > 0 && sr.Rows[n-1].Name != "" {
		next = sr.Rows[n-1].Name
	}
	sr.Rows = append(sr.Rows, pki.DNAttr{Name: next})
	return sr
}

// Example is the placeholder of a row's value field.
func (sr sanRows) Example(typ string) string {
	for _, t := range sr.Types {
		if t.Name == typ {
			return t.Example
		}
	}
	return ""
}

// parseSANRows reads the rows san.N.type / san.N.val and the copy
// switches into an OpenSSL name list; rows without a value are dropped.
// A plain "san" list, if sent, is added as it is.
func parseSANRows(r *http.Request) string {
	var items []string
	if r.PostFormValue("sancopycn") != "" {
		items = append(items, "DNS:copycn")
	}
	if r.PostFormValue("sancopyemail") != "" {
		items = append(items, "email:copy")
	}
	items = append(items, sanRowItems(r)...)
	if v := strings.TrimSpace(r.PostFormValue("san")); v != "" {
		items = append(items, v)
	}
	return strings.Join(items, ", ")
}

// sanRowItems reads the rows san.N.type / san.N.val alone, without the
// copy switches, as OpenSSL names ("DNS:www.example.org").
func sanRowItems(r *http.Request) []string {
	var items []string
	for i := 0; i < maxSANRows; i++ {
		t := strings.TrimSpace(r.PostFormValue("san." + strconv.Itoa(i) + ".type"))
		v := strings.TrimSpace(r.PostFormValue("san." + strconv.Itoa(i) + ".val"))
		switch {
		case v == "":
		case t == "":
			items = append(items, v)
		default:
			items = append(items, t+":"+v)
		}
	}
	return items
}

func bitsFromForm(r *http.Request, prefix string, n int) int {
	v := 0
	for i := 0; i < n; i++ {
		if r.PostFormValue(prefix+strconv.Itoa(i)) != "" {
			v |= 1 << i
		}
	}
	return v
}

// KeyTab is the key tab the editor shows: "request" (a certificate for a
// request), "existing" or "new".
func (f *editorForm) KeyTab() string {
	switch {
	case f.Kind == "cert" && (f.FromReq != 0 || f.KeyMode == "request"):
		return "request"
	case f.KeyMode == "existing":
		return "existing"
	}
	return "new"
}

// parseEditor reads the editor's form fields.
func parseEditor(r *http.Request, kind string, snap *db.Snapshot) *editorForm {
	f := defaultEditor(kind, snap)
	g := r.PostFormValue
	on := func(k string) bool { return g(k) != "" }
	f.Name, f.Comment = strings.TrimSpace(g("name")), g("comment")
	f.Subject = parseSubjectRows(r)
	f.KeyMode, f.NewKey = g("keymode"), g("newkey")
	f.KeyID, _ = strconv.ParseInt(g("keyid"), 10, 64)
	f.Signer = g("signer")
	// The key tab decides: a request chosen under another tab is ignored.
	if f.KeyMode == "request" && kind == "cert" {
		f.FromReq, _ = strconv.ParseInt(g("fromreq"), 10, 64)
	}
	f.ReqSubject, f.CopyReqExt = on("reqsubject"), on("copyreqext")
	f.Hash = g("hash")
	f.NotBefore, f.NotAfter = g("notbefore"), g("notafter")
	// Absent (a form sent without the period): keep the default period.
	if _, ok := r.PostForm["validn"]; ok {
		f.ValidN, _ = strconv.Atoi(g("validn"))
	}
	if _, ok := r.PostForm["validunit"]; ok {
		f.ValidUnit = g("validunit")
	}
	// Midnight has no meaning for hours; the form switches it off.
	f.Midnight, f.NoExpiry = on("midnight") && f.ValidUnit != "h", on("noexpiry")
	f.Source, _ = strconv.Atoi(g("source"))
	e := &f.Ext
	e.CA, _ = strconv.Atoi(g("ca"))
	e.BCCritical, e.PathLen = on("bccritical"), strings.TrimSpace(g("pathlen"))
	e.SubKey, e.AuthKey = on("subkey"), on("authkey")
	e.KeyUse, e.KUCritical = bitsFromForm(r, "ku.", len(pki.KeyUsageNames)), on("kucritical")
	for _, n := range pki.EKUNames {
		if on("eku." + n) {
			e.EKU = append(e.EKU, n)
		}
	}
	for _, o := range strings.Split(g("ekuother"), ",") {
		if o = strings.TrimSpace(o); o != "" {
			e.EKU = append(e.EKU, o)
		}
	}
	e.EKUCrit = on("ekucritical")
	e.SubAltName, e.IssAltName, e.CRLDist = parseSANRows(r), g("ian"), g("crldist")
	e.AuthInfAcc, e.NameCons, e.OCSPStaple = g("aia"), g("namecons"), on("ocspstaple")
	e.PubCDP, e.PubAIA, e.PubOCSP = on("pubcdp"), on("pubaia"), on("pubocsp")
	e.NSCertType = bitsFromForm(r, "ns.", len(pki.NSCertTypeNames))
	e.NSComment = g("nscomment")
	e.NSBaseURL, e.NSRevocationURL, e.NSCARevocationURL = g("nsbaseurl"), g("nsrevurl"), g("nscarevurl")
	e.NSRenewalURL, e.NSCAPolicyURL, e.NSSSLServerName = g("nsrenewurl"), g("nspolicyurl"), g("nssslname")
	e.AdvExt = strings.ReplaceAll(g("advext"), "\r\n", "\n")
	f.ID, _ = strconv.ParseInt(g("id"), 10, 64)
	if id, ok := strings.CutPrefix(g("template"), "p:"); ok {
		if p := profileByID(id); p != nil && p.Link == "" {
			f.Profile = id
		}
	} else {
		f.TemplateID, _ = strconv.ParseInt(g("template"), 10, 64)
	}
	return f
}

var unitByIndex = []string{tmpl.Days: "d", tmpl.Months: "m", tmpl.Years: "y", tmpl.Hours: "h"}

// applyTemplate copies a template's subject and/or extensions and validity
// into the editor.
func (f *editorForm) applyTemplate(d *store.TemplateData, subject, ext bool) {
	if subject {
		f.fillSubject(d.Subject)
	}
	if ext {
		f.Ext = d.Ext
		f.ValidN = d.Validity.N
		if d.Validity.Unit >= 0 && d.Validity.Unit < len(unitByIndex) {
			f.ValidUnit = unitByIndex[d.Validity.Unit]
		}
		f.Midnight, f.NoExpiry = d.Validity.Midnight, d.Validity.NoExpiry
		f.NotAfter = ""
	}
}

// unitIndex is the unit of a tmpl.Validity for one of the form, days for an
// unknown one.
func unitIndex(unit string) int { return max(0, slices.Index(unitByIndex, unit)) }

// templateData converts the form into a template.
func (f *editorForm) templateData() store.TemplateData {
	return store.TemplateData{ID: f.ID, Name: f.Name, Comment: f.Comment, Subject: f.subject(), Ext: f.Ext,
		Validity: tmpl.Validity{N: f.ValidN, Unit: unitIndex(f.ValidUnit), Midnight: f.Midnight, NoExpiry: f.NoExpiry}}
}

// snapMidnight shows the times that midnight issues with: not before at
// 00:00 and an explicit not after at 23:59:59 of their days (UTC, as the
// fields). app.js does the same as the switch is turned.
func (f *editorForm) snapMidnight() {
	if !f.Midnight || f.Kind != "cert" {
		return
	}
	if t, err := parseLocal(f.NotBefore); err == nil {
		f.NotBefore = t.Format("2006-01-02") + "T00:00"
	}
	if t, err := parseLocal(f.NotAfter); err == nil {
		f.NotAfter = t.Format("2006-01-02") + "T23:59:59"
	}
}

func parseLocal(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, errors.New("empty")
	}
	for _, layout := range []string{"2006-01-02T15:04", "2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.ParseInLocation(layout, s, time.UTC); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid date %q", s)
}

// params converts the form into store.IssueParams.
func (f *editorForm) params() (store.IssueParams, error) {
	p := store.IssueParams{Request: f.Kind == "request", Name: f.Name, Comment: f.Comment, Subject: f.subject(),
		Hash: f.Hash, Ext: f.Ext, Source: f.Source, FromReqID: f.FromReq, ReqSubject: f.ReqSubject, CopyReqExt: f.CopyReqExt}
	if p.Request {
		p.FromReqID = 0
	}
	if f.KeyMode == "request" && !p.Request && p.FromReqID == 0 {
		return p, errors.New("no request chosen")
	}
	if f.KeyMode == "existing" {
		p.KeyID = f.KeyID
	} else if p.FromReqID == 0 {
		spec, err := parseKeyChoice(f.NewKey)
		if err != nil || !offeredKey(f.NewKey) {
			return p, fmt.Errorf("unknown key type %q", f.NewKey)
		}
		p.NewKey = spec
	}
	if !p.Request && f.Signer != "self" && f.Signer != "" {
		id, err := strconv.ParseInt(f.Signer, 10, 64)
		if err != nil {
			return p, err
		}
		p.SignerID = id
	}
	if p.Request {
		return p, nil
	}
	nb, err := parseLocal(f.NotBefore)
	if err != nil {
		return p, fmt.Errorf("not before: %w", err)
	}
	na := nb
	if f.NotAfter != "" {
		if na, err = parseLocal(f.NotAfter); err != nil {
			return p, fmt.Errorf("not after: %w", err)
		}
	} else {
		_, na = tmpl.Validity{N: f.ValidN, Unit: unitIndex(f.ValidUnit)}.Span(nb)
	}
	if f.Midnight { // from 00:00:00 to 23:59:59
		nb = time.Date(nb.Year(), nb.Month(), nb.Day(), 0, 0, 0, 0, time.UTC)
		na = time.Date(na.Year(), na.Month(), na.Day(), 23, 59, 59, 0, time.UTC)
	}
	p.NotBefore, p.NotAfter, p.NoExpiry = nb, na, f.NoExpiry
	return p, nil
}

// editorChoices lists keys, signers and requests for the editor.
type editorChoices struct {
	Keys     []choice
	Signers  []choice
	Requests []choice
}

type choice struct {
	ID    int64
	Label string
	Note  string
	Weak  bool // a CA with a weak key, see pki.PublicKeyInfo.Weak
}

func choices(snap *db.Snapshot) editorChoices {
	var ch editorChoices
	used := map[int64]bool{}
	keyByID := map[int64]*db.Key{}
	for _, c := range snap.Certs {
		used[c.KeyID] = true
	}
	for _, r := range snap.Requests {
		used[r.KeyID] = true
	}
	var usedKeys []choice
	for _, k := range snap.Keys {
		keyByID[k.ID] = k
		if !k.Usable() {
			continue
		}
		pk := pki.DescribePublicKey(k.Public)
		if pk.Algorithm == "X25519" {
			continue // cannot sign a certificate or request
		}
		c := choice{ID: k.ID, Label: k.Name, Note: fmt.Sprintf("%s %d", pk.Algorithm, pk.Bits)}
		if used[k.ID] {
			usedKeys = append(usedKeys, c)
		} else {
			ch.Keys = append(ch.Keys, c)
		}
	}
	ch.Keys = append(ch.Keys, usedKeys...) // unused keys first
	now := time.Now()
	for _, c := range snap.Certs {
		k := keyByID[c.KeyID]
		if !c.CA || !k.Usable() {
			continue
		}
		info := pki.DescribeCert(c.DER)
		if !info.NoExpiry && info.NotAfter.Before(now) {
			continue
		}
		note := info.CommonName
		if note == c.Name {
			note = ""
		}
		ch.Signers = append(ch.Signers, choice{ID: c.ID, Label: c.Name, Note: note})
	}
	for _, r := range snap.Requests {
		note := ""
		if r.Signed {
			note = "signed"
		}
		ch.Requests = append(ch.Requests, choice{ID: r.ID, Label: r.Name, Note: note})
	}
	return ch
}

// caSigners are the signers that may issue another CA certificate: their
// path length constraint, if any, is above 0.
func caSigners(snap *db.Snapshot) []choice {
	der := map[int64][]byte{}
	for _, c := range snap.Certs {
		der[c.ID] = c.DER
	}
	var out []choice
	for _, c := range choices(snap).Signers {
		if _, pathLen := pki.CAPathLen(der[c.ID]); pathLen != 0 {
			out = append(out, c)
		}
	}
	return out
}

// similar prefills the editor from an existing certificate or request.
func similar(f *editorForm, snap *db.Snapshot, id int64) {
	var der []byte
	for _, c := range snap.Certs {
		if c.ID == id {
			der = c.DER
			f.Name = c.Name
			if c.IssuerID != 0 && c.IssuerID != c.ID {
				f.Signer = strconv.FormatInt(c.IssuerID, 10)
			}
		}
	}
	for _, r := range snap.Requests {
		if r.ID == id {
			der = r.DER
			f.Name = r.Name
		}
	}
	if der == nil {
		return
	}
	var subject []byte
	var keyType string
	if c, err := pki.ParseCertificate(der); err == nil {
		subject = c.RawSubject
		pubCDP, pubAIA, pubOCSP := f.Ext.PubCDP, f.Ext.PubAIA, f.Ext.PubOCSP
		f.Ext = pki.SpecWithAdvanced(c.Extensions)
		f.Ext.PubCDP, f.Ext.PubAIA, f.Ext.PubOCSP = pubCDP, pubAIA, pubOCSP
		f.Hash = pki.HashChoice(c.Raw)
		n, unit := tmpl.PeriodOf(c.NotBefore, c.NotAfter)
		f.ValidN, f.ValidUnit = n, unitByIndex[unit]
		f.NoExpiry = c.NotAfter.Year() == 9999
		keyType = pki.DescribePublicKey(c.RawSubjectPublicKeyInfo).Algorithm
		if keyType == "RSA" {
			f.NewKey = fmt.Sprintf("RSA:%d", pki.DescribePublicKey(c.RawSubjectPublicKeyInfo).Bits)
		}
	} else if r, err := pki.ParseCertificateRequest(der); err == nil {
		subject = r.RawSubject
		f.Ext = pki.SpecWithAdvanced(r.Extensions)
		f.Hash = pki.HashChoice(r.Raw)
		keyType = pki.DescribePublicKey(r.RawSubjectPublicKeyInfo).Algorithm
	}
	switch keyType {
	case "EC":
		if info := pki.DescribePublicKey(der); info.Bits == 384 {
			f.NewKey = "EC:P-384"
		}
	case "Ed25519":
		f.NewKey = "Ed25519"
	}
	f.fillSubject(pki.NameAttrs(subject))
}

func (s *Server) editorPage(w http.ResponseWriter, r *http.Request) {
	kind := r.PathValue("kind")
	if kind != "cert" && kind != "request" && kind != "template" {
		http.NotFound(w, r)
		return
	}
	ds := dbSession(r)
	snap, err := ds.Handle.Snapshot(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	f := defaultEditor(kind, snap)
	q := r.URL.Query()
	// The issuer's published CRL and certificate and the OCSP responder are
	// offered, checked; a template applied below decides for itself.
	f.Ext.PubCDP, f.Ext.PubAIA = s.published(), s.published()
	f.Ext.PubOCSP = s.answersOCSP(ds.DBName, snap, atoi64(q.Get("signer")))
	if p := profileByID(q.Get("profile")); p != nil && p.Link == "" {
		f.applyProfile(p, snap)
	}
	// A CA's default template applies when issuing with it, then an
	// explicitly chosen template.
	if sg, err := strconv.ParseInt(q.Get("signer"), 10, 64); err == nil {
		for _, c := range snap.Certs {
			if c.ID == sg && c.Authority != nil && c.Authority.TemplateID != 0 {
				if d, err := ds.Handle.LoadTemplate(r.Context(), c.Authority.TemplateID); err == nil {
					f.applyTemplate(d, true, true)
					f.TemplateID = c.Authority.TemplateID
				}
			}
		}
	}
	if id, err := strconv.ParseInt(q.Get("template"), 10, 64); err == nil {
		if d, err := ds.Handle.LoadTemplate(r.Context(), id); err == nil {
			f.applyTemplate(d, true, true)
			f.TemplateID = id
		}
	}
	if id, err := strconv.ParseInt(q.Get("similar"), 10, 64); err == nil {
		similar(f, snap, id)
	}
	if id, err := strconv.ParseInt(q.Get("req"), 10, 64); err == nil && kind == "cert" {
		f.FromReq = id
		for _, rq := range snap.Requests {
			if rq.ID == id {
				f.Name = rq.Name
				if info := pki.DescribeRequest(rq.DER); info.ParseError == "" {
					f.fillSubject(info.SubjectAttrs())
				}
			}
		}
	}
	if sg := q.Get("signer"); sg != "" {
		f.Signer = sg
	}
	if q.Get("source") == "transformed" {
		f.Source = 3
	}
	s.renderEditor(w, r, http.StatusOK, f, snap, "")
}

// templateEditPage edits an existing template in the editor.
func (s *Server) templateEditPage(w http.ResponseWriter, r *http.Request) {
	id, ok := itemID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	ds := dbSession(r)
	snap, err := ds.Handle.Snapshot(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	d, err := ds.Handle.LoadTemplate(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	f := defaultEditor("template", snap)
	f.applyTemplate(d, true, true)
	f.ID, f.Name, f.Comment = id, d.Name, d.Comment
	s.renderEditor(w, r, http.StatusOK, f, snap, "")
}

func (s *Server) renderEditor(w http.ResponseWriter, r *http.Request, status int, f *editorForm, snap *db.Snapshot, errKey string, errArgs ...any) {
	f.snapMidnight()
	title := "editor.title." + f.Kind
	tab := "certs"
	switch f.Kind {
	case "request":
		tab = "requests"
	case "template":
		tab = "templates"
	}
	var templates []choice
	for _, t := range snap.Templates {
		templates = append(templates, choice{ID: t.ID, Label: t.Name})
	}
	var profileIDs []string
	for _, p := range profiles {
		if p.Link == "" {
			profileIDs = append(profileIDs, p.ID)
		}
	}
	pr := s.printer(r)
	expert := store.Expert(snap)
	// Back leads to the item the editor was opened from (an item's
	// Options menu passes back=, kept through a failed submit), to the
	// template being edited, or else to the chooser or the list.
	dbn := dbSession(r).DBName
	back, backT := chooserBack(r, dbn), "nav.backto.create"
	if tab != "certs" {
		back, backT = dbPath(dbn)+tab, "nav.backto."+tab
	}
	origin := ""
	if b := backPath(r.FormValue("back"), dbn); strings.HasPrefix(b, dbPath(dbn)+"item/") {
		origin = b
	}
	if f.Kind == "template" && f.ID != 0 {
		origin = dbPath(dbn) + "item/" + strconv.FormatInt(f.ID, 10)
	}
	if origin != "" {
		back, backT = origin, "nav.backtoitem"
	}
	p := &page{Title: title, Tab: tab, Error: errKey, ExpertForm: "editor", Data: map[string]any{
		"Back": back, "BackT": backT, "Origin": origin,
		"Published": s.published(), "OCSP": len(s.store.OCSPURLs()) > 0, "BaseURLs": s.store.BaseURLs,
		"F": f, "C": choices(snap), "Hashes": pki.HashChoices, "SubjectRows": newSubjectRows(f.Subject, subjectKeys),
		"Confirm": f.confirm, "ConfirmForm": "editor",
		"KU": pki.KeyUsageNames, "EKU": pki.EKUNames, "NS": pki.NSCertTypeNames,
		"NoNetscape": snap.Settings["disable_netscape"] == "yes", "ErrArgs": errArgs, "Templates": templates,
		"Profiles": profileIDs, "Expert": expert, "Picker": newKeyPicker("newkey", f.NewKey, snap.Settings, expert),
		"Sum": f.summaries(pr.T, snap), "Diff": f.profileDiff(pr.T, snap), "ExpertUsed": f.expertUsed(pr.T, snap),
		"SANRows": newSANRows(f.Ext.SubAltName), "Folds": foldState(r, expert),
		"Help": editorHelp(pr.T, helpOptions{Kind: f.Kind, Published: s.published(), BaseURLs: s.store.BaseURLs,
			NoNetscape: snap.Settings["disable_netscape"] == "yes"}),
	}}
	if len(errArgs) > 0 {
		p.ErrorArg = fmt.Sprint(errArgs[0])
	}
	s.render(w, r, status, "editor", p)
}

// foldNames are the editor's folded sections ([data-fold]).
var foldNames = []string{"key", "validity", "ext"}

// foldState tells which folded sections are open: as the form reports
// them (fold.<name>, kept up to date by app.js), so that reloading the
// form with the expert switch or Apply leaves them as they were; on a
// fresh form they are open in expert mode.
func foldState(r *http.Request, expert bool) map[string]bool {
	m := map[string]bool{}
	for _, n := range foldNames {
		m[n] = expert
		if r.Method == http.MethodPost {
			if v := r.PostFormValue("fold." + n); v != "" {
				m[n] = v == "1"
			}
		}
	}
	return m
}

// published reports whether CRLs and CA certificates are published (base
// URLs configured), so that CDP and AIA can point there.
func (s *Server) published() bool { return len(s.store.BaseURLs) > 0 }

// answersOCSP reports whether OCSP requests for certificates of the CA
// caID are answered, or for those of any CA when it is 0: only then do new
// certificates name the responder by default.
func (s *Server) answersOCSP(dbName string, snap *db.Snapshot, caID int64) bool {
	if len(s.store.OCSPURLs()) == 0 || !s.store.ServesOCSP(dbName) {
		return false
	}
	now := time.Now()
	return slices.ContainsFunc(snap.Certs, func(c *db.Cert) bool {
		return c.CA && (caID == 0 || c.ID == caID) && store.OCSPStatusOf(snap, c, now).Answers()
	})
}

func keyPasswords(r *http.Request, snap *db.Snapshot) store.KeyPasswords {
	pw := r.PostFormValue("keypass")
	if pw == "" {
		return nil
	}
	kp := store.KeyPasswords{}
	for _, k := range snap.Keys {
		if k.Protection == db.ProtPassword {
			kp[k.ID] = []byte(pw)
		}
	}
	return kp
}

// tryKeyPassword counts a try of a key's own password (keyPasswords) before
// it is checked, false when there were too many wrong ones. The caller
// passes on what became of it: only a wrong password stays counted.
func (s *Server) tryKeyPassword(r *http.Request, ds *session.Session) (done func(err error), ok bool) {
	return s.tryPassword(ds, r.PostFormValue("keypass"))
}

func (s *Server) tryPassword(ds *session.Session, pw string) (done func(err error), ok bool) {
	if pw == "" {
		return func(error) {}, true
	}
	if !s.keyLimit.Take(ds.ID) {
		return nil, false
	}
	return func(err error) {
		if !errors.Is(err, store.ErrNeedKeyPassword) && !errors.Is(err, pki.ErrWrongPassword) {
			s.keyLimit.Forgive(ds.ID)
		}
	}, true
}

// editorSubmit validates (htmx preview) or creates.
func (s *Server) editorSubmit(w http.ResponseWriter, r *http.Request) {
	kind := r.PathValue("kind")
	if kind != "cert" && kind != "request" && kind != "template" {
		http.NotFound(w, r)
		return
	}
	ds := dbSession(r)
	snap, err := ds.Handle.Snapshot(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	f := parseEditor(r, kind, snap)
	switch action := r.PostFormValue("action"); action {
	case "summaries":
		// app.js refreshes the folded sections' summaries as the form changes.
		s.writeJSON(w, http.StatusOK, f.summaries(s.printer(r).T, snap))
		return
	case "expert-on", "expert-off":
		v := map[string]string{"expert": "no"}
		if action == "expert-on" {
			v["expert"] = "yes"
		}
		if err := ds.Handle.SetSettings(r.Context(), v); err != nil {
			s.fail(w, r, err)
			return
		}
		if snap, err = ds.Handle.Snapshot(r.Context()); err != nil {
			s.fail(w, r, err)
			return
		}
		s.renderEditor(w, r, http.StatusOK, f, snap, "")
		return
	case "apply-all", "apply-subject", "apply-ext":
		if p := profileByID(f.Profile); p != nil {
			if action != "apply-subject" {
				f.applyProfile(p, snap)
			}
			s.renderEditor(w, r, http.StatusOK, f, snap, "")
			return
		}
		d, err := ds.Handle.LoadTemplate(r.Context(), f.TemplateID)
		if err != nil {
			s.renderEditor(w, r, http.StatusUnprocessableEntity, f, snap, "editor.error.notemplate")
			return
		}
		f.applyTemplate(d, action != "apply-ext", action != "apply-subject")
		s.renderEditor(w, r, http.StatusOK, f, snap, "")
		return
	}
	if kind == "template" && r.PostFormValue("action") != "validate" {
		id, err := ds.Handle.SaveTemplate(r.Context(), f.templateData())
		if err != nil {
			s.renderEditor(w, r, http.StatusUnprocessableEntity, f, snap, "editor.error.input", err.Error())
			return
		}
		s.log.Info("template saved", "db", ds.DBName, "id", id)
		http.Redirect(w, r, dbPath(ds.DBName)+"item/"+strconv.FormatInt(id, 10)+"?notice=saved", http.StatusSeeOther)
		return
	}
	if f.Name == "" && f.FromReq != 0 && kind == "cert" {
		for _, rq := range snap.Requests {
			if rq.ID == f.FromReq {
				f.Name = rq.Name
			}
		}
	}
	if f.Name == "" {
		for _, a := range f.subject() {
			if a.Name == "CN" {
				f.Name = a.Value
			}
		}
	}
	p, perr := f.params()
	if kind == "cert" && r.PostFormValue("action") == "review" {
		if perr != nil {
			s.renderEditor(w, r, http.StatusUnprocessableEntity, f, snap, "editor.error.input", perr.Error())
			return
		}
		f.confirm = s.certSummary(r, snap, f)
		s.renderEditor(w, r, http.StatusOK, f, snap, "")
		return
	}
	if r.PostFormValue("action") == "validate" {
		res := map[string]any{"fragment": "preview"}
		pg := &page{Data: res}
		if kind == "template" {
			p.Request, p.NewKey, p.SignerID = false, &pki.KeySpec{Type: "Ed25519"}, 0
			p.Subject = f.subject()
			if len(p.Subject) == 0 {
				p.Subject = []pki.DNAttr{{Name: "CN", Value: "—"}}
			}
			perr = nil
		}
		if perr != nil {
			res["Err"] = perr.Error()
		} else if exts, subject, err := ds.Handle.Preview(r.Context(), p); err != nil {
			res["Err"] = err.Error()
		} else {
			res["Subject"] = pki.FormatName(subject)
			res["Exts"] = pki.DecodeExtensions(exts)
		}
		s.render(w, r, http.StatusOK, "editor", pg)
		return
	}
	s.issue(w, r, snap, f, func(errKey string, args ...any) {
		s.renderEditor(w, r, http.StatusUnprocessableEntity, f, snap, errKey, args...)
	})
}

// issue creates the certificate or request of a form and redirects to it;
// on failure it calls fail with a message key and its arguments.
func (s *Server) issue(w http.ResponseWriter, r *http.Request, snap *db.Snapshot, f *editorForm, fail func(errKey string, args ...any)) {
	ds := dbSession(r)
	p, err := f.params()
	if err != nil {
		fail("editor.error.input", err.Error())
		return
	}
	p.KeyPass = keyPasswords(r, snap)
	id, err := ds.Handle.Issue(r.Context(), p, ds.Keyring())
	var miss *store.MissingAttrError
	var blocked *store.BlockedKeyError
	switch {
	case errors.Is(err, store.ErrNeedKeyPassword):
		fail("editor.error.keypass")
		return
	case errors.As(err, &miss):
		fail("editor.error.mandatory", miss.Attr)
		return
	case errors.As(err, &blocked):
		fail(blockedError(blocked))
		return
	case err != nil:
		fail("editor.error.input", err.Error())
		return
	}
	s.log.Info("created", "db", ds.DBName, "kind", f.Kind, "id", id, "name", p.Name, "profile", f.Profile)
	http.Redirect(w, r, dbPath(ds.DBName)+"item/"+strconv.FormatInt(id, 10)+"?notice=created", http.StatusSeeOther)
}

// keyTypePage lets the user pick the kind of key before its form: a key
// for certificates, an SSH key or an OpenPGP key.
func (s *Server) keyTypePage(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	snap, err := ds.Handle.Snapshot(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	base := dbPath(ds.DBName)
	cards := []purposeCard{
		{ID: "key", Title: "profile.certkey", Help: "profile.certkey.help", Summary: certKeys.summary(snap.Settings), Href: base + "new/key"},
		{ID: "ssh", Title: "profile.ssh", Help: "profile.ssh.help", Summary: sshKeys.summary(snap.Settings), Href: base + "new/sshkey"},
		{ID: "openpgp", Title: "profile.openpgp", Help: "profile.openpgp.help", Summary: pgpKeys.summary(snap.Settings), Href: base + "new/pgpkey"},
	}
	s.render(w, r, http.StatusOK, "newkeytype", &page{Title: "newkeytype.title", Tab: "keys", Data: map[string]any{"Cards": cards}})
}

func (s *Server) newKeyPage(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	snap, err := ds.Handle.Snapshot(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	typ := certKeys.preselected(snap.Settings)
	if t := r.URL.Query().Get("type"); offeredKey(t) {
		typ = t
	}
	s.render(w, r, http.StatusOK, "newkey", &page{Title: "newkey.title", Tab: "keys",
		Data: map[string]any{"Picker": newKeyPicker("type", typ, snap.Settings, store.Expert(snap))}})
}

func (s *Server) newKey(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	name := strings.TrimSpace(r.PostFormValue("name"))
	typ := r.PostFormValue("type")
	snap, err := ds.Handle.Snapshot(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	data := map[string]any{"Picker": newKeyPicker("type", typ, snap.Settings, store.Expert(snap)), "Name": name}
	spec, err := parseKeyChoice(typ)
	if err != nil || !offeredKey(typ) || name == "" {
		s.render(w, r, http.StatusUnprocessableEntity, "newkey", &page{Title: "newkey.title", Tab: "keys",
			Error: "newkey.error.input", Data: data})
		return
	}
	kr := ds.Keyring()
	id, err := ds.Handle.GenerateKey(r.Context(), name, "", *spec, kr)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.log.Info("key generated", "db", ds.DBName, "id", id, "type", typ)
	http.Redirect(w, r, dbPath(ds.DBName)+"item/"+strconv.FormatInt(id, 10)+"?notice=created", http.StatusSeeOther)
}
