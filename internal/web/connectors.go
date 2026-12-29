package web

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/mailsvb/openkca/internal/acme"
	"github.com/mailsvb/openkca/internal/acmeserver"
	"github.com/mailsvb/openkca/internal/auth"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/est"
	"github.com/mailsvb/openkca/internal/estserver"
	"github.com/mailsvb/openkca/internal/issuance"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/store"
)

// connectorRow is a connector in the list.
type connectorRow struct {
	C        *db.Connector
	CA       string // the CA's name
	URL      string // path of the connector
	Page     string // path of its page, "" = none
	Problem  string // reason code, "" = active
	Issued   int
	Selected bool // checked, when the delete dialog is shown without JavaScript
}

// Subject rule modes in the form.
var ruleModes = []string{issuance.ModeRequired, issuance.ModeOptional, issuance.ModeFixed, issuance.ModeForbidden}

// connectorForm is the state of the connector form.
type connectorForm struct {
	ID      int64
	Type    string // db.ConnectorEST or db.ConnectorACME
	Name    string
	Label   string
	Enabled bool
	CAID    int64
	// Password is typed by hand and shown again with the form; "" keeps the
	// current one (without one, OpenKCA offers to generate it).
	Password string
	Auth     est.Auth          // EST only
	ACME     acme.Config       // ACME only, without its rules
	Cfg      issuance.Rules    // the rules of either type
	Rules    []issuance.DNRule // subject rules plus Blank empty rows, as the form shows them
	// Blank is how many empty subject rule rows the form shows switched on
	// (the + button adds one); they are not stored.
	Blank int
	// AskGenerate opens the dialog that asks whether to generate a password.
	AskGenerate bool
}

// est and acme are the form's settings as the connector's configuration.
func (f *connectorForm) est() est.Config {
	return est.Config{Version: est.Version, Auth: f.Auth, Rules: f.Cfg}
}

func (f *connectorForm) acme() acme.Config {
	c := f.ACME
	c.Version, c.Rules = acme.Version, f.Cfg
	return c
}

func (f *connectorForm) validate() []string {
	if f.Type == db.ConnectorACME {
		return f.acme().Validate()
	}
	return f.est().Validate()
}

func (f *connectorForm) marshal() ([]byte, error) {
	if f.Type == db.ConnectorACME {
		return f.acme().Marshal()
	}
	return f.est().Marshal()
}

// PublicDNS: internal names are allowed, but only public DNS servers are
// asked, unless the system's DNS server is (see the switch in the form).
func (f *connectorForm) PublicDNS() bool {
	c := f.acme()
	c.SystemDNS = false
	return c.InternalNamesPublicDNS()
}

// unmetSubject lists the subject entries the database requires that no
// certificate of an ACME connector could have. Only the CN depends on the
// request.
func unmetSubject(snap *db.Snapshot, rules []issuance.DNRule) []string {
	have := map[string]bool{"2.5.4.3": true}
	for _, d := range rules {
		if oid, err := pki.AttrOID(d.Attr); err == nil && d.Value != "" {
			have[oid.String()] = true
		}
	}
	var out []string
	for _, m := range splitList(snap.Settings["mandatory_dn"]) {
		if oid, err := pki.AttrOID(m); err == nil && !have[oid.String()] {
			out = append(out, pki.AttrShortName(oid))
		}
	}
	return out
}

func (s *Server) connectorPath(r *http.Request, rest string) string {
	return dbPath(dbSession(r).DBName) + "connectors" + rest
}

// problemOf is why a connector of database dbName cannot serve, "" when it
// can: the server of the connector's type decides.
func (s *Server) problemOf(ctx context.Context, dbName string, snap *db.Snapshot, c *db.Connector) string {
	switch c.Type {
	case db.ConnectorEST:
		return s.est.Problem(ctx, dbName, snap, c)
	case db.ConnectorACME:
		return s.acme.Problem(ctx, dbName, snap, c)
	}
	return "unsupported"
}

// connectorProblem is problemOf for the request's database.
func (s *Server) connectorProblem(r *http.Request, snap *db.Snapshot, c *db.Connector) string {
	return s.problemOf(r.Context(), dbSession(r).DBName, snap, c)
}

// connectorTypes are the kinds of connector, in the order the list's
// filter offers them.
var connectorTypes = []string{db.ConnectorEST, db.ConnectorACME}

func knownConnector(c *db.Connector) bool { return slices.Contains(connectorTypes, c.Type) }

// connectorType is a connector type in the list's filter.
type connectorType struct {
	Key string
	On  bool
}

// connectorColumns are the list's columns the column chooser can hide.
var connectorColumns = []Column{
	{"type", "connector.col.type"}, {"url", "connector.col.url"}, {"ca", "connector.col.ca"},
	{"status", "connector.col.status"}, {"issued", "connector.col.issued"}, {"lastused", "connector.col.lastused"},
}

func (s *Server) connectorList(w http.ResponseWriter, r *http.Request) {
	p, ok := s.connectorListData(w, r, "", nil)
	if !ok {
		return
	}
	switch r.URL.Query().Get("notice") {
	case "deleted":
		p.Notice, p.NoticeArg = "connector.notice.deleted", r.URL.Query().Get("n")
	}
	if r.URL.Query().Get("error") == "connector.error.delete" {
		p.Error, p.ErrorArg = "connector.error.delete", r.URL.Query().Get("n")
	}
	s.render(w, r, http.StatusOK, "connectors", p)
}

// connectorListData builds the connector list, with the dialog to show
// open and the connectors to show checked.
func (s *Server) connectorListData(w http.ResponseWriter, r *http.Request, dialog string, selected []int64) (*page, bool) {
	snap, err := dbSession(r).Handle.Snapshot(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return nil, false
	}
	query := r.URL.Query()
	q := strings.ToLower(strings.TrimSpace(query.Get("q")))
	// A sent filter form lists the checked types; without one, every type.
	var types []connectorType
	filtered := false
	for _, t := range connectorTypes {
		on := query.Get("f") == "" || slices.Contains(query["type"], t)
		filtered = filtered || !on
		types = append(types, connectorType{t, on})
	}
	var rows []connectorRow
	for _, c := range snap.Connectors {
		if query.Get("f") != "" && !slices.Contains(query["type"], c.Type) {
			continue
		}
		// Only connectors of a type this version knows have a URL and a page.
		detail := ""
		if knownConnector(c) {
			detail = s.connectorPage(r, c)
		}
		row := connectorRow{C: c, URL: connectorURLPath(c), Page: detail, Problem: s.connectorProblem(r, snap, c),
			Issued: len(store.IssuedBy(snap, c.ID)), Selected: slices.Contains(selected, c.ID)}
		if ca := certByID(snap, c.CAID); ca != nil {
			row.CA = ca.Name
		}
		if !matches(q, c.Name, c.Label, row.URL, row.CA) {
			continue
		}
		rows = append(rows, row)
	}
	p := &page{Title: "tab.connectors", Tab: "connectors", Data: map[string]any{
		"Rows": rows, "Total": len(snap.Connectors), "Q": query.Get("q"), "Types": types, "Filtered": filtered,
		"Columns": connectorColumns, "Served": s.est.Served(dbSession(r).DBName), "CAs": len(store.ConnectorCAs(snap, time.Now())),
		"fragment": "connectorrows", "Dialog": dialog, "Selected": len(selected),
	}}
	if r.Header.Get("HX-Target") != "rows" {
		delete(p.Data, "fragment")
	}
	return p, true
}

// connectorURLPath is the path clients reach a connector at, "" for an
// unknown type.
func connectorURLPath(c *db.Connector) string {
	switch c.Type {
	case db.ConnectorEST:
		return estserver.PathPrefix + c.Label + "/"
	case db.ConnectorACME:
		return acmeserver.PathPrefix + c.Label + "/directory"
	}
	return ""
}

// connectorsDelete deletes the connectors selected in the list. Sent
// without confirm (a form sent without JavaScript), it shows the list with
// the confirmation dialog open instead.
func (s *Server) connectorsDelete(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	ids := trashIDs(r)
	if len(ids) == 0 {
		s.redirect(w, r, s.connectorPath(r, ""))
		return
	}
	if r.PostFormValue("confirm") != "1" {
		if p, ok := s.connectorListData(w, r, "delete", ids); ok {
			s.render(w, r, http.StatusOK, "connectors", p)
		}
		return
	}
	ds := dbSession(r)
	n, failed := 0, 0
	for _, id := range ids {
		if err := ds.Handle.DeleteConnector(r.Context(), id); err != nil {
			s.log.Warn("connector delete failed", "db", ds.DBName, "id", id, "err", err)
			failed++
			continue
		}
		s.log.Info("connector deleted", "db", ds.DBName, "id", id)
		n++
	}
	if failed > 0 {
		s.redirect(w, r, s.connectorPath(r, "?error=connector.error.delete&n="+strconv.Itoa(failed)))
		return
	}
	s.redirect(w, r, s.connectorPath(r, "?notice=deleted&n="+strconv.Itoa(n)))
}

func certByID(snap *db.Snapshot, id int64) *db.Cert {
	for _, c := range snap.Certs {
		if c.ID == id {
			return c
		}
	}
	return nil
}

func connectorID(r *http.Request, snap *db.Snapshot) *db.Connector {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return nil
	}
	return snap.Connector(id)
}

// estConnectorID is connectorID for the pages that read the settings as an
// EST connector's: nil for a connector of another type.
func estConnectorID(r *http.Request, snap *db.Snapshot) *db.Connector {
	if c := connectorID(r, snap); c != nil && c.Type == db.ConnectorEST {
		return c
	}
	return nil
}

// knownConnectorID is connectorID for the pages every known type has.
func knownConnectorID(r *http.Request, snap *db.Snapshot) *db.Connector {
	if c := connectorID(r, snap); c != nil && knownConnector(c) {
		return c
	}
	return nil
}

// connectorPage is the path of a connector's page, of the list for a type
// that has none.
func (s *Server) connectorPage(r *http.Request, c *db.Connector) string {
	if !knownConnector(c) {
		return s.connectorPath(r, "")
	}
	return s.connectorPath(r, "/"+strconv.FormatInt(c.ID, 10))
}

// newConnectorForm starts a connector: the defaults, the newest usable CA
// and its default template's extensions and validity, if it has one.
func newConnectorForm(snap *db.Snapshot, typ string) *connectorForm {
	f := &connectorForm{Type: typ, Enabled: true}
	if typ == db.ConnectorACME {
		f.ACME = acme.Default()
		f.Cfg = f.ACME.Rules
	} else {
		c := est.Default()
		c.Auth.User = "est"
		f.Auth, f.Cfg = c.Auth, c.Rules
	}
	cas := store.ConnectorCAs(snap, time.Now())
	if len(cas) > 0 {
		ca := cas[len(cas)-1]
		f.CAID = ca.ID
	}
	return f
}

func formFromConnector(c *db.Connector) (*connectorForm, error) {
	f := &connectorForm{ID: c.ID, Type: c.Type, Name: c.Name, Label: c.Label, Enabled: c.Enabled, CAID: c.CAID}
	if c.Type == db.ConnectorACME {
		cfg, err := acme.Parse([]byte(c.Config))
		f.ACME, f.Cfg = cfg, cfg.Rules
		return f, err
	}
	cfg, err := est.Parse([]byte(c.Config))
	f.Auth, f.Cfg = cfg.Auth, cfg.Rules
	return f, err
}

// editor returns the certificate properties as the editor's form, which
// renders and parses them (profilefields.html).
func (f *connectorForm) editor(snap *db.Snapshot) *editorForm {
	ef := defaultEditor("template", snap)
	d := f.Cfg.Profile
	ef.applyTemplate(&d, false, true)
	return ef
}

func splitList(v string) []string {
	var out []string
	for _, x := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' }) {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// parseConnectorForm reads the connector form over the stored settings
// (the password hash stays unless a new password was typed).
func parseConnectorForm(r *http.Request, snap *db.Snapshot, base *connectorForm) *connectorForm {
	g := r.PostFormValue
	on := func(k string) bool { return g(k) != "" }
	f := *base
	f.Name, f.Label = strings.TrimSpace(g("c.name")), strings.ToLower(strings.TrimSpace(g("c.label")))
	f.Enabled = on("c.enabled")
	f.CAID, _ = strconv.ParseInt(g("c.ca"), 10, 64)
	f.Password = g("c.password")
	c := &f.Cfg
	isACME := f.Type == db.ConnectorACME
	if isACME {
		parseACMEFields(r, &f.ACME)
	} else {
		f.Auth.User, f.Auth.Reenroll = strings.TrimSpace(g("c.user")), on("c.reenroll")
	}
	k := &c.Keys
	k.RSAMinBits, _ = strconv.Atoi(g("c.rsamin"))
	k.RSAMaxBits, _ = strconv.Atoi(g("c.rsamax"))
	if !on("c.rsa") {
		k.RSAMinBits, k.RSAMaxBits = 0, 0
	}
	pick := func(prefix string, names []string) []string {
		var out []string
		for _, n := range names {
			if on(prefix + n) {
				out = append(out, n)
			}
		}
		return out
	}
	k.ECCurves = pick("c.ec.", curveNames())
	k.EdDSA = pick("c.ed.", []string{"Ed25519", "Ed448"})
	k.MLDSA = pick("c.mldsa.", mldsaNames())
	k.SLHDSA = pick("c.slhdsa.", slhdsaNames())
	k.Composite = pick("c.comp.", compositeNames())
	k.MinCSRHash = g("c.minhash")
	// Subject rules: rows without an attribute are left out; rows the form
	// shows switched off are not sent at all.
	c.Subject.Rules, f.Blank = nil, 0
	if isACME {
		// The CN is one of the order's names; everything else is fixed, as
		// clients prove names only.
		c.Subject.Rules = []issuance.DNRule{{Attr: "CN", Mode: issuance.ModeOptional}}
	}
	for i := 0; i < maxSubjectRows; i++ {
		n := strconv.Itoa(i)
		attr := strings.TrimSpace(g("c.rattr." + n))
		if attr == "" {
			if _, sent := r.PostForm["c.rattr."+n]; sent {
				f.Blank++
			}
			continue
		}
		if isACME {
			c.Subject.Rules = append(c.Subject.Rules, issuance.DNRule{Attr: attr, Mode: issuance.ModeFixed, Value: strings.TrimSpace(g("c.rvalue." + n))})
			continue
		}
		c.Subject.Rules = append(c.Subject.Rules, issuance.DNRule{Attr: attr, Mode: g("c.rmode." + n),
			Value: g("c.rvalue." + n), Pattern: strings.TrimSpace(g("c.rpattern." + n))})
	}
	c.Subject.Unlisted = issuance.UnlistedDrop
	if g("c.unlisted") == issuance.UnlistedReject {
		c.Subject.Unlisted = issuance.UnlistedReject
	}
	san := &c.SAN
	san.DNS = issuance.DNSRule{Enabled: on("c.dns"), Patterns: splitList(g("c.dnspat"))}
	san.IP = issuance.IPRule{Enabled: on("c.ip"), CIDRs: splitList(g("c.ipcidr"))}
	san.Email = issuance.EmailRule{Enabled: on("c.email"), Domains: splitList(g("c.emaildom"))}
	san.URI = issuance.URIRule{Enabled: on("c.uri"), Prefixes: splitList(g("c.uripre"))}
	san.Wildcards, san.CopyCN, san.CopyEmail = on("c.wild"), on("sancopycn"), on("sancopyemail")
	san.CopySANToCN = on("c.sancn")
	san.Max, _ = strconv.Atoi(g("c.max"))
	ef := parseEditor(r, "template", snap)
	// The names added to every certificate: the SAN rows alone, the copy
	// switches are the SAN rules' CopyCN and CopyEmail.
	ef.Ext.SubAltName = strings.Join(sanRowItems(r), ", ")
	d := ef.templateData()
	d.Subject = nil
	c.Profile = d
	// The purpose or template applied last stays while the properties it
	// set are as it left them.
	c.Preset = ""
	if p := g("c.preset"); p != "" && g("c.presetsig") == presetSig(d) {
		c.Preset = p
	}
	return &f
}

// parseACMEFields reads the fields only ACME connectors have. A number
// that is none becomes 0, which the settings' check refuses where it has no
// meaning.
func parseACMEFields(r *http.Request, c *acme.Config) {
	g := r.PostFormValue
	c.EAB, c.Terms, c.TermsRequired = g("a.eab") != "", strings.TrimSpace(g("a.terms")), g("a.termsreq") != ""
	c.SystemDNS = g("a.systemdns") != ""
	c.Challenges = nil
	for _, t := range acme.ChallengeTypes {
		if g("a.ch."+t) != "" {
			c.Challenges = append(c.Challenges, t)
		}
	}
	c.DNS, c.Networks = splitList(g("a.dns")), splitList(g("a.networks"))
	for name, v := range map[string]*int{"a.hours": &c.OrderHours, "a.retry": &c.RetrySeconds, "a.recheck": &c.RecheckSeconds,
		"a.proofhours": &c.ProofHours, "a.maxorders": &c.MaxOrders, "a.cleanorders": &c.CleanOrders, "a.cleancerts": &c.CleanCerts} {
		*v, _ = strconv.Atoi(strings.TrimSpace(g(name)))
	}
}

// presetSig fingerprints the certificate properties a purpose or template
// sets (validity and extensions, without the fixed SANs), so that the form
// can tell whether they were changed since it was applied.
func presetSig(d store.TemplateData) string {
	e := d.Ext
	e.SubAltName = ""
	for _, l := range []*[]string{&e.EKU, &e.CRLMirrors, &e.CAIssuers} {
		if len(*l) == 0 {
			*l = nil
		}
	}
	b, _ := json.Marshal(struct {
		Ext      pki.ExtSpec
		Validity any
	}{e, d.Validity})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:12])
}

func curveNames() []string {
	var out []string
	for _, c := range pki.ECCurves {
		out = append(out, c.Name)
	}
	return out
}

func mldsaNames() []string {
	var out []string
	for _, p := range pki.MLDSAParamSets {
		out = append(out, p.Name)
	}
	return out
}

func slhdsaNames() []string {
	var out []string
	for _, p := range pki.SLHDSAParamSets {
		out = append(out, p.Name)
	}
	return out
}

func compositeNames() []string {
	var out []string
	for _, a := range pki.CompositeAlgs {
		out = append(out, a.Name)
	}
	return out
}

// randomPassword returns a new connector password: 24 characters.
func randomPassword() string {
	b := make([]byte, 18)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (s *Server) renderConnectorForm(w http.ResponseWriter, r *http.Request, status int, f *connectorForm, snap *db.Snapshot,
	errKey string, problems []string) {
	isACME := f.Type == db.ConnectorACME
	blank, keys := issuance.DNRule{Mode: issuance.ModeOptional}, subjectKeys
	rules := append([]issuance.DNRule{}, f.Cfg.Subject.Rules...)
	if isACME {
		blank.Mode = issuance.ModeFixed
		isCN := func(a string) bool { return a == "CN" }
		keys = slices.DeleteFunc(slices.Clone(keys), isCN)
		rules = slices.DeleteFunc(rules, func(d issuance.DNRule) bool { return isCN(d.Attr) })
	}
	for range f.Blank {
		rules = append(rules, blank)
	}
	f.Rules = rules
	sanRows := newSANRows(f.Cfg.Profile.Ext.SubAltName)
	sanRows.CopyCN, sanRows.CopyEmail = f.Cfg.SAN.CopyCN, f.Cfg.SAN.CopyEmail
	toCN := f.Cfg.SAN.CopySANToCN
	sanRows.SANToCN = &toCN
	var cas []choice
	for _, c := range store.ConnectorCAs(snap, time.Now()) {
		cas = append(cas, choice{ID: c.ID, Label: c.Name})
	}
	if f.CAID != 0 && !slices.ContainsFunc(cas, func(c choice) bool { return c.ID == f.CAID }) {
		if ca := certByID(snap, f.CAID); ca != nil {
			cas = append(cas, choice{ID: ca.ID, Label: ca.Name, Note: "unusable"})
		}
	}
	var templates []choice
	for _, t := range snap.Templates {
		templates = append(templates, choice{ID: t.ID, Label: t.Name})
	}
	var profileIDs []string
	for _, p := range profiles {
		if p.Link == "" && p.Group == "cert" {
			profileIDs = append(profileIDs, p.ID)
		}
	}
	pr := s.printer(r)
	ef := f.editor(snap)
	expert := store.Expert(snap)
	action := s.connectorPath(r, "/new/"+f.Type)
	if f.ID != 0 {
		action = s.connectorPath(r, "/"+strconv.FormatInt(f.ID, 10)+"/edit")
	}
	tab := "connectors"
	presetSigV := ""
	if f.Cfg.Preset != "" {
		presetSigV = presetSig(f.Cfg.Profile)
	}
	s.render(w, r, status, "connectoredit", &page{Title: "connector.title.edit", Tab: tab, Error: errKey, ExpertForm: "connector", Data: map[string]any{
		"CF": f, "F": ef, "Action": action, "CAs": cas, "Modes": ruleModes, "Templates": templates, "Profiles": profileIDs,
		"Curves": curveNames(), "EdDSA": []string{"Ed25519", "Ed448"}, "MLDSA": mldsaNames(), "SLHDSA": slhdsaNames(), "Composite": compositeNames(),
		"Hashes": []string{"SHA-256", "SHA-384", "SHA-512"}, "Problems": problems, "Served": s.est.Served(dbSession(r).DBName),
		"Challenges": acme.ChallengeTypes, "Published": s.published(), "OCSP": len(s.store.OCSPURLs()) > 0, "BaseURLs": s.store.BaseURLs, "KU": pki.KeyUsageNames, "EKU": pki.EKUNames,
		"NS": pki.NSCertTypeNames, "NoNetscape": snap.Settings["disable_netscape"] == "yes", "Expert": expert,
		"Sum": ef.summaries(pr.T, snap), "ExpertUsed": ef.expertUsed(pr.T, snap), "Folds": foldState(r, expert),
		"SANRows": sanRows, "NewRule": blank, "Keys": keys,
		"PresetSig": presetSigV, "HideProfile": !expert,
		"Help": append(connectorHelp(pr.T, f.Type), editorHelp(pr.T, helpOptions{Kind: "template", Published: s.published(), BaseURLs: s.store.BaseURLs,
			NoNetscape: snap.Settings["disable_netscape"] == "yes", Connector: true})...),
	}})
}

func (s *Server) connectorNew(typ string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		snap, err := dbSession(r).Handle.Snapshot(r.Context())
		if err != nil {
			s.fail(w, r, err)
			return
		}
		s.renderConnectorForm(w, r, http.StatusOK, newConnectorForm(snap, typ), snap, "", nil)
	}
}

func (s *Server) connectorCreate(typ string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { s.saveConnector(w, r, typ) }
}

func (s *Server) connectorEdit(w http.ResponseWriter, r *http.Request) {
	snap, err := dbSession(r).Handle.Snapshot(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	c := knownConnectorID(r, snap)
	if c == nil {
		http.NotFound(w, r)
		return
	}
	f, err := formFromConnector(c)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.renderConnectorForm(w, r, http.StatusOK, f, snap, "", nil)
}

func (s *Server) connectorSave(w http.ResponseWriter, r *http.Request) { s.saveConnector(w, r, "") }

// saveConnector creates a connector of the type typ, or updates the one the
// address names when typ is empty; action=apply fills the
// certificate properties from a purpose or template instead. A connector
// left without a password is not saved but asks whether to generate one;
// action=save-generate is the answer yes.
func (s *Server) saveConnector(w http.ResponseWriter, r *http.Request, typ string) {
	ds := dbSession(r)
	ctx := r.Context()
	snap, err := ds.Handle.Snapshot(ctx)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	base := newConnectorForm(snap, typ)
	var existing *db.Connector
	if typ == "" {
		if existing = knownConnectorID(r, snap); existing == nil {
			http.NotFound(w, r)
			return
		}
		if base, err = formFromConnector(existing); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	f := parseConnectorForm(r, snap, base)
	switch action := r.PostFormValue("action"); action {
	case "expert-on", "expert-off":
		// The app bar's expert switch: the form is shown again as it was.
		v := map[string]string{"expert": "no"}
		if action == "expert-on" {
			v["expert"] = "yes"
		}
		if err := ds.Handle.SetSettings(ctx, v); err != nil {
			s.fail(w, r, err)
			return
		}
		if snap, err = ds.Handle.Snapshot(ctx); err != nil {
			s.fail(w, r, err)
			return
		}
		s.renderConnectorForm(w, r, http.StatusOK, f, snap, "", nil)
		return
	}
	if r.PostFormValue("action") == "summaries" {
		s.writeJSON(w, http.StatusOK, f.editor(snap).summaries(s.printer(r).T, snap))
		return
	}
	if r.PostFormValue("action") == "addrule" {
		// the + of the subject rules, sent without JavaScript: one more row
		f.Blank++
		s.renderConnectorForm(w, r, http.StatusOK, f, snap, "", nil)
		return
	}
	if r.PostFormValue("action") == "apply" {
		// The purpose or template applied is kept with the connector (until
		// the properties it set are changed); the empty choice drops it.
		ef := f.editor(snap)
		sel := r.PostFormValue("template")
		applied := false
		if id, ok := strings.CutPrefix(sel, "p:"); ok {
			if p := profileByID(id); p != nil {
				ef.applyProfile(p, snap)
				applied = true
			}
		} else if id, _ := strconv.ParseInt(sel, 10, 64); id != 0 {
			if d, err := ds.Handle.LoadTemplate(ctx, id); err == nil {
				ef.applyTemplate(d, false, true)
				applied = true
			}
		}
		san := f.Cfg.Profile.Ext.SubAltName
		f.Cfg.Profile = ef.templateData()
		f.Cfg.Profile.Subject, f.Cfg.Profile.Ext.SubAltName = nil, san
		f.Cfg.Profile.Ext.CA = 2
		f.Cfg.Preset = ""
		if applied {
			f.Cfg.Preset = sel
		}
		s.renderConnectorForm(w, r, http.StatusOK, f, snap, "", nil)
		return
	}
	typedLabel := f.Label
	if f.Label == "" {
		// A label left empty: a random one (UUID version 4).
		f.Label = uuid.NewString()
	}
	generated := ""
	if f.Type == db.ConnectorEST && f.Password == "" && f.Auth.PassHash == "" {
		// Kept out of f.Password, which the form shows again.
		generated = randomPassword()
		f.Auth.PassHash = auth.HashPassword([]byte(generated))
	}
	if f.Password != "" {
		if len(f.Password) < 12 {
			s.renderConnectorForm(w, r, http.StatusBadRequest, f, snap, "connector.err.password", nil)
			return
		}
		f.Auth.PassHash = auth.HashPassword([]byte(f.Password))
	}
	switch {
	case f.Name == "":
		s.renderConnectorForm(w, r, http.StatusBadRequest, f, snap, "connector.err.name", nil)
		return
	case !store.ValidConnectorLabel(f.Label):
		s.renderConnectorForm(w, r, http.StatusBadRequest, f, snap, "connector.err.label", nil)
		return
	case f.CAID == 0 || store.ConnectorCAProblem(snap, &db.Connector{CAID: f.CAID}, time.Now()) != "":
		s.renderConnectorForm(w, r, http.StatusBadRequest, f, snap, "connector.err.ca", nil)
		return
	}
	problems := f.validate()
	if f.Type == db.ConnectorACME {
		for _, a := range unmetSubject(snap, f.Cfg.Subject.Rules) {
			problems = append(problems, s.printer(r).T("connector.acme.err.mandatory", a))
		}
	}
	if len(problems) > 0 {
		s.renderConnectorForm(w, r, http.StatusBadRequest, f, snap, "connector.err.config", problems)
		return
	}
	// The label names a URL path shared by all databases.
	owners := s.est.Owners
	if f.Type == db.ConnectorACME {
		owners = s.acme.Owners
	}
	for _, owner := range owners(ctx, f.Label) {
		if owner != ds.DBName {
			s.renderConnectorForm(w, r, http.StatusBadRequest, f, snap, "connector.err.labeltaken", nil)
			return
		}
	}
	if generated != "" && r.PostFormValue("action") != "save-generate" {
		// Everything else is fine: ask before a password is generated.
		f.Label, f.AskGenerate = typedLabel, true
		s.renderConnectorForm(w, r, http.StatusOK, f, snap, "", nil)
		return
	}
	cfg, err := f.marshal()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	c := &db.Connector{Type: f.Type}
	if existing != nil {
		cc := *existing
		c = &cc
	}
	c.Name, c.Label, c.CAID, c.Enabled, c.Config = f.Name, f.Label, f.CAID, f.Enabled, string(cfg)
	action := ""
	if existing != nil && (f.Password != "" || generated != "") {
		action = "connector.password"
	}
	if err := ds.Handle.SaveConnector(ctx, c, action); err != nil {
		if errors.Is(err, db.ErrLabelTaken) {
			s.renderConnectorForm(w, r, http.StatusBadRequest, f, snap, "connector.err.labeltaken", nil)
			return
		}
		s.fail(w, r, err)
		return
	}
	if generated != "" {
		s.renderConnector(w, r, c.ID, generated)
		return
	}
	s.redirect(w, r, s.connectorPath(r, "/"+strconv.FormatInt(c.ID, 10)))
}

func (s *Server) connectorView(w http.ResponseWriter, r *http.Request) {
	snap, err := dbSession(r).Handle.Snapshot(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	c := knownConnectorID(r, snap)
	if c == nil {
		http.NotFound(w, r)
		return
	}
	s.renderConnector(w, r, c.ID, "")
}

// renderConnector shows a connector; password is a generated password to
// show this once.
func (s *Server) renderConnector(w http.ResponseWriter, r *http.Request, id int64, password string) {
	ds := dbSession(r)
	snap, err := ds.Handle.Snapshot(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	c := snap.Connector(id)
	if c == nil {
		http.NotFound(w, r)
		return
	}
	issued := store.IssuedBy(snap, c.ID)
	slices.Reverse(issued)
	if len(issued) > 50 {
		issued = issued[:50]
	}
	ca := certByID(snap, c.CAID)
	data := map[string]any{
		"C": c, "CA": ca, "Problem": s.connectorProblem(r, snap, c), "Issued": issued, "Password": password,
		"URL": "https://" + r.Host + connectorURLPath(c), "P": "",
	}
	data["Proxy"], data["ProxyAddr"] = s.proxyProblem(r)
	if c.Type == db.ConnectorACME {
		if err := s.acmeCounts(r, c, data); err != nil {
			s.fail(w, r, err)
			return
		}
		cfg, _ := acme.Parse([]byte(c.Config))
		data["ACME"], data["PublicDNS"] = cfg, cfg.InternalNamesPublicDNS()
		data["URL"], data["Terms"] = s.acme.BaseURL(r)+connectorURLPath(c), s.acme.TermsURL(r, cfg)
	} else {
		data["Cfg"], _ = est.Parse([]byte(c.Config))
	}
	// ?dialog=delete shows the delete dialog open, with the error of a
	// failed attempt inside it.
	if r.Method == http.MethodGet && r.URL.Query().Get("dialog") == "delete" {
		data["Dialog"] = "delete"
		if e := r.URL.Query().Get("error"); e == "connector.err.confirm" {
			data["DialogError"] = e
		}
	}
	s.render(w, r, http.StatusOK, "connector", &page{Title: "connector.title", Tab: "connectors", Data: data})
}

// acmeCounts adds how many accounts and orders an ACME connector has, which
// go with it when it is deleted.
func (s *Server) acmeCounts(r *http.Request, c *db.Connector, data map[string]any) error {
	accounts, orders, err := dbSession(r).Handle.DB.ACME().Counts(r.Context(), c.ID)
	data["Accounts"], data["Orders"] = accounts, orders
	return err
}

// connectorMenu answers with a connector's actions and their dialog, for
// the menu of its row in the list (see itemMenu).
func (s *Server) connectorMenu(w http.ResponseWriter, r *http.Request) {
	snap, err := dbSession(r).Handle.Snapshot(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	c := connectorID(r, snap)
	if c == nil {
		http.NotFound(w, r)
		return
	}
	q := r.URL.Query()
	data := map[string]any{"C": c, "P": rowPrefix, "ListBack": rowBack(q.Get("back"), dbSession(r).DBName)}
	if c.Type == db.ConnectorACME {
		if err := s.acmeCounts(r, c, data); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	if q.Get("dialog") == "delete" {
		data["Dialog"] = "delete"
		if e := q.Get("error"); e == "connector.err.confirm" {
			data["DialogError"] = e
		}
	}
	s.render(w, r, http.StatusOK, "connectorrowmenu", &page{Tab: "connectors", Data: data})
}

func (s *Server) connectorToggle(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	snap, err := ds.Handle.Snapshot(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	c := connectorID(r, snap)
	if c == nil {
		http.NotFound(w, r)
		return
	}
	cc := *c
	cc.Enabled = !c.Enabled
	action := "connector.disable"
	if cc.Enabled {
		action = "connector.enable"
	}
	if err := ds.Handle.SaveConnector(r.Context(), &cc, action); err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.afterRow(w, r, c.ID, "") {
		s.redirect(w, r, s.connectorPage(r, c))
	}
}

// connectorPassword replaces the password with a generated one, shown once.
func (s *Server) connectorPassword(w http.ResponseWriter, r *http.Request) {
	if !s.confirmed(w, r) {
		return
	}
	ds := dbSession(r)
	snap, err := ds.Handle.Snapshot(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	c := estConnectorID(r, snap)
	if c == nil {
		http.NotFound(w, r)
		return
	}
	cfg, err := est.Parse([]byte(c.Config))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	pw := randomPassword()
	cfg.Auth.PassHash = auth.HashPassword([]byte(pw))
	b, err := cfg.Marshal()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	cc := *c
	cc.Config = string(b)
	if err := ds.Handle.SaveConnector(r.Context(), &cc, "connector.password"); err != nil {
		s.fail(w, r, err)
		return
	}
	s.renderConnector(w, r, c.ID, pw)
}

func (s *Server) connectorDelete(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	snap, err := ds.Handle.Snapshot(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	c := connectorID(r, snap)
	if c == nil {
		http.NotFound(w, r)
		return
	}
	if r.PostFormValue("confirm") != c.Label {
		if !s.afterRow(w, r, c.ID, "dialog=delete&error=connector.err.confirm") {
			s.redirect(w, r, s.connectorPage(r, c)+"?dialog=delete&error=connector.err.confirm")
		}
		return
	}
	if err := ds.Handle.DeleteConnector(r.Context(), c.ID); err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.afterRow(w, r, c.ID, "notice=deleted&n=1") {
		s.redirect(w, r, s.connectorPath(r, ""))
	}
}

// connectorTest evaluates a pasted CSR against the connector's rules
// without signing anything.
func (s *Server) connectorTest(w http.ResponseWriter, r *http.Request) {
	snap, err := dbSession(r).Handle.Snapshot(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	c := estConnectorID(r, snap)
	if c == nil {
		http.NotFound(w, r)
		return
	}
	cfg, err := est.Parse([]byte(c.Config))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	ca := certByID(snap, c.CAID)
	if ca == nil {
		s.renderConnectorTest(w, r, c, nil, nil, "connector.err.ca")
		return
	}
	cc, err := pki.ParseCertificate(ca.DER)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	der := decodeCSR(r.PostFormValue("csr"))
	if der == nil {
		s.renderConnectorTest(w, r, c, nil, nil, "connector.err.csr")
		return
	}
	d, violations := issuance.Evaluate(cfg.Rules, cc, der, time.Now())
	s.renderConnectorTest(w, r, c, &d, violations, "")
}

// decodeCSR reads a pasted CSR: PEM or bare base64.
func decodeCSR(v string) []byte {
	v = strings.TrimSpace(v)
	if strings.HasPrefix(v, "-----BEGIN") {
		lines := strings.Split(v, "\n")
		var body []string
		for _, l := range lines {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "-----") {
				body = append(body, l)
			}
		}
		v = strings.Join(body, "")
	}
	b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(v), ""))
	if err != nil || len(b) == 0 {
		return nil
	}
	return b
}

func (s *Server) renderConnectorTest(w http.ResponseWriter, r *http.Request, c *db.Connector, d *issuance.Decision,
	violations []issuance.Violation, errKey string) {
	data := map[string]any{"C": c, "D": d, "Violations": violations, "fragment": "connectortest"}
	if d != nil && len(violations) == 0 {
		var parts []string
		for _, a := range d.Subject {
			parts = append(parts, a.Name+"="+a.Value)
		}
		data["Subject"] = strings.Join(parts, ", ")
		data["Validity"] = d.NotBefore.UTC().Format("2006-01-02") + " – " + d.NotAfter.UTC().Format("2006-01-02")
	}
	status := http.StatusOK
	if errKey != "" {
		status = http.StatusBadRequest
	}
	if !isHTMX(r) {
		// without htmx: show the result on the connector page
		snap, _ := dbSession(r).Handle.Snapshot(r.Context())
		cfg, _ := est.Parse([]byte(c.Config))
		data["Cfg"], data["CA"], data["Problem"] = cfg, certByID(snap, c.CAID), s.connectorProblem(r, snap, c)
		data["Issued"] = store.IssuedBy(snap, c.ID)
		data["P"] = ""
		data["Proxy"], data["ProxyAddr"] = s.proxyProblem(r)
		data["URL"] = "https://" + r.Host + estserver.PathPrefix + c.Label + "/"
		delete(data, "fragment")
	}
	s.render(w, r, status, "connector", &page{Title: "connector.title", Tab: "connectors", Error: errKey, Data: data})
}
