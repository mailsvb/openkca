package web

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mailsvb/openkca/internal/codec"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/store"
	"github.com/mailsvb/openkca/internal/tmpl"
)

// Column describes a list column; Key doubles as the CSS class suffix used
// to hide it.
type Column struct{ Key, Label string }

var columns = map[string][]Column{
	"keys": {{"name", "col.name"}, {"type", "col.keytype"}, {"size", "col.size"}, {"private", "col.private"},
		{"use", "col.usecount"}, {"date", "col.date"}, {"comment", "col.comment"}},
	"requests": {{"name", "col.name"}, {"cn", "col.cn"}, {"signed", "col.signed"}, {"key", "col.key"},
		{"sigalg", "col.sigalg"}, {"date", "col.date"}, {"comment", "col.comment"}},
	"certs": {{"name", "col.name"}, {"cn", "col.cn"}, {"ca", "col.ca"}, {"serial", "col.serial"},
		{"notbefore", "col.notbefore"}, {"notafter", "col.notafter"}, {"status", "col.status"},
		{"key", "col.key"}, {"crlexpire", "col.crlexpire"}, {"comment", "col.comment"}},
	"templates": {{"name", "col.name"}, {"cn", "col.cn"}, {"date", "col.date"},
		{"comment", "col.comment"}},
	"crls": {{"name", "col.name"}, {"issuer", "col.issuer"}, {"number", "col.crlnumber"},
		{"thisupdate", "col.thisupdate"}, {"nextupdate", "col.nextupdate"}, {"revoked", "col.revokedcount"},
		{"comment", "col.comment"}},
}

// Row is one list row; Cells is keyed by column key.
type Row struct {
	ID       int64
	Depth    int
	Cells    map[string]string
	Classes  map[string]string // per cell CSS class (expiry colours)
	Unusable bool
	// Certificate tree: the row this one is nested under (0 at the top
	// level) and whether rows are nested under this one.
	ParentID    int64
	HasChildren bool
	// Tree marks a row of the certificate tree; Guides holds one class per
	// indent column for the dotted lines: g-pipe (an ancestor's line passes
	// through), g-blank, and last g-tee or g-end (this row's connector).
	Tree     bool
	Guides   []string
	Selected bool // checked, when the delete dialog is shown without JavaScript
	// More makes this the row that loads the rest of a long list; only
	// ParentID is set besides it.
	More *moreRow

	cert   *db.Cert // a certificate, whose cells certCells makes
	status certStatus
}

// treeGuides fills Tree and Guides of rows listed depth-first.
func treeGuides(rows []Row) {
	last := make([]bool, len(rows))
	var more []bool
	for i := len(rows) - 1; i >= 0; i-- {
		d := rows[i].Depth
		for len(more) <= d {
			more = append(more, false)
		}
		last[i] = !more[d]
		more[d] = true
		for k := d + 1; k < len(more); k++ {
			more[k] = false
		}
	}
	var lastAt []bool
	for i := range rows {
		d := rows[i].Depth
		lastAt = append(lastAt[:d], last[i])
		rows[i].Tree = true
		rows[i].Guides = nil
		if d == 0 {
			continue
		}
		for l := 1; l < d; l++ {
			if lastAt[l] {
				rows[i].Guides = append(rows[i].Guides, "g-blank")
			} else {
				rows[i].Guides = append(rows[i].Guides, "g-pipe")
			}
		}
		if last[i] {
			rows[i].Guides = append(rows[i].Guides, "g-end")
		} else {
			rows[i].Guides = append(rows[i].Guides, "g-tee")
		}
	}
}

// certStatus classifies a certificate for the list's colours.
type certStatus struct {
	Status   string // message key
	Revoked  *db.Revocation
	Unusable bool
	After    string // CSS class of the notAfter cell
	Before   string
}

// expiryWarn parses settings.cert_expiry ("80%", "4W", "30D") and returns
// the warning time for a certificate.
func expiryWarn(setting string, nb, na time.Time) time.Time {
	if setting == "" {
		setting = "80%"
	}
	unit := setting[len(setting)-1:]
	n, err := strconv.Atoi(setting[:len(setting)-1])
	if err != nil {
		n, unit = 80, "%"
	}
	switch unit {
	case "D":
		return na.AddDate(0, 0, -n)
	case "W":
		return na.AddDate(0, 0, -7*n)
	}
	return nb.Add(time.Duration(float64(na.Sub(nb)) * float64(n) / 100))
}

func truthy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "yes", "true", "1", "y":
		return true
	}
	return false
}

// noExpiry reports whether a certificate has no expiry date.
func noExpiry(c *db.Cert) bool { return c.NotAfter.Equal(pki.NoExpiry) }

func statusOf(c *db.Cert, revs map[string]*db.Revocation, snap *db.Snapshot, now time.Time) certStatus {
	st := certStatus{Status: "status.valid"}
	if r, ok := revs[revKey(c.IssuerID, c.Serial)]; ok && c.IssuerID != c.ID {
		st.Revoked, st.Status, st.Unusable = r, "status.revoked", true
	}
	colors := !truthy(snap.Settings["no_expire_colors"])
	switch {
	case noExpiry(c):
		if colors {
			st.After = "exp-none"
		}
	case c.NotAfter.Before(now):
		if st.Revoked == nil {
			st.Status = "status.expired"
		}
		st.Unusable = true
		if colors {
			st.After = "exp-red"
		}
	case expiryWarn(snap.Settings["cert_expiry"], c.NotBefore, c.NotAfter).Before(now):
		if st.Revoked == nil {
			st.Status = "status.expiring"
		}
		if colors {
			st.After = "exp-yellow"
		}
	}
	if c.NotBefore.After(now) {
		if st.Revoked == nil {
			st.Status = "status.notyet"
		}
		if colors {
			st.Before = "exp-red"
		}
	}
	return st
}

func revKey(caID int64, serial string) string { return strconv.FormatInt(caID, 10) + "/" + serial }

// index holds lookups derived from a snapshot, for one request only: it is
// not safe for concurrent use.
type index struct {
	snap     *db.Snapshot
	names    map[int64]string
	certs    map[int64]*db.Cert
	keys     map[int64]*db.Key
	revs     map[string]*db.Revocation
	useCount map[int64]int
	children map[int64][]*db.Cert
	infos    map[int64]*pki.CertInfo // the certificates parsed so far, see info
}

func newIndex(snap *db.Snapshot) *index {
	ix := &index{snap: snap, names: map[int64]string{}, certs: map[int64]*db.Cert{}, keys: map[int64]*db.Key{},
		revs: map[string]*db.Revocation{}, useCount: map[int64]int{}, children: map[int64][]*db.Cert{},
		infos: map[int64]*pki.CertInfo{}}
	for _, k := range snap.Keys {
		ix.names[k.ID], ix.keys[k.ID] = k.Name, k
	}
	for _, r := range snap.Requests {
		ix.names[r.ID] = r.Name
		if r.KeyID != 0 {
			ix.useCount[r.KeyID]++
		}
	}
	for _, c := range snap.Certs {
		ix.names[c.ID], ix.certs[c.ID] = c.Name, c
		if c.KeyID != 0 {
			ix.useCount[c.KeyID]++
		}
	}
	for _, c := range snap.Certs {
		if c.IssuerID != 0 && c.IssuerID != c.ID && ix.certs[c.IssuerID] != nil {
			ix.children[c.IssuerID] = append(ix.children[c.IssuerID], c)
		}
	}
	for _, t := range snap.Templates {
		ix.names[t.ID] = t.Name
	}
	for _, c := range snap.CRLs {
		ix.names[c.ID] = c.Name
	}
	for _, r := range snap.Revocations {
		ix.revs[revKey(r.CAID, r.Serial)] = r
	}
	return ix
}

// info describes a certificate of the snapshot. Parsing is slow, so it is
// done on first use only; lists use the fields stored in db.Cert instead.
func (ix *index) info(c *db.Cert) *pki.CertInfo {
	info := ix.infos[c.ID]
	if info == nil {
		info = pki.DescribeCert(c.DER)
		ix.infos[c.ID] = info
	}
	return info
}

// matchesCert reports whether a certificate's names, comment, subject,
// serial number or SHA-256 fingerprint contain q. The subject's text and
// the fingerprint are only made when the search gets that far.
func matchesCert(q string, c *db.Cert) bool {
	return matches(q, c.Name, c.Comment, c.Serial) || matches(q, pki.FormatName(c.Subject)) ||
		matches(q, strings.ReplaceAll(fmt.Sprintf("% X", sha256.Sum256(c.DER)), " ", ":"))
}

func matches(q string, fields ...string) bool {
	if q == "" {
		return true
	}
	for _, f := range fields {
		if strings.Contains(strings.ToLower(f), q) {
			return true
		}
	}
	return false
}

func boolKey(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func (s *Server) list(w http.ResponseWriter, r *http.Request) {
	tab := r.PathValue("tab")
	if _, ok := columns[tab]; !ok {
		http.NotFound(w, r)
		return
	}
	p, ok := s.listData(w, r, tab, "", nil)
	if !ok {
		return
	}
	itemMessages(p, r.URL.Query())
	switch r.URL.Query().Get("notice") {
	case "imported":
		p.Notice, p.NoticeArg = "importitems.done", r.URL.Query().Get("n")
	case "deleted.n":
		p.Notice, p.NoticeArg = "list.notice.deleted", r.URL.Query().Get("n")
	case "converted":
		p.Notice, p.NoticeArg = "converted.done", r.URL.Query().Get("name")
	case "converted.ownpass":
		p.Notice, p.NoticeArg = "converted.ownpass", r.URL.Query().Get("n")
	}
	if r.URL.Query().Get("error") == "list.error.delete" {
		p.Error, p.ErrorArg = "list.error.delete", r.URL.Query().Get("n")
	}
	s.render(w, r, http.StatusOK, "list", p)
}

// listData builds the page of an item list (tab one of columns), with
// the dialog to show open and the rows to show checked.
func (s *Server) listData(w http.ResponseWriter, r *http.Request, tab, dialog string, selected []int64) (*page, bool) {
	cols := columns[tab]
	ds := dbSession(r)
	snap, err := ds.Handle.Snapshot(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return nil, false
	}
	ix := newIndex(snap)
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	plain := r.URL.Query().Get("view") == "plain"
	hideUnusable := r.URL.Query().Get("unusable") == "hide"
	if _, set := r.URL.Query()["unusable"]; !set && r.URL.Query().Get("f") == "" {
		hideUnusable = truthy(snap.Settings["hide_unusable"])
	}
	now := time.Now()
	var rows []Row
	switch tab {
	case "keys":
		onlyLegacy := r.URL.Query().Get("legacy") != ""
		for _, k := range snap.Keys {
			if onlyLegacy && !k.Legacy {
				continue
			}
			pk := pki.DescribePublicKey(k.Public)
			if !matches(q, k.Name, k.Comment, pk.Algorithm, pk.SHA256) {
				continue
			}
			priv := "private.none"
			if k.HasPrivate {
				priv = "private.db"
				switch k.Protection {
				case db.ProtPassword:
					priv = "private.own"
				case db.ProtToken:
					priv = "private.token"
				}
			}
			algo := pk.Algorithm
			if pk.Curve != "" {
				algo += " " + pk.Curve
			}
			rows = append(rows, Row{ID: k.ID, Cells: map[string]string{
				"name": k.Name, "type": algo, "size": strconv.Itoa(pk.Bits), "private": priv,
				"use": strconv.Itoa(ix.useCount[k.ID]), "date": k.Date.UTC().Format("2006-01-02"), "comment": k.Comment,
			}})
		}
	case "requests":
		for _, rq := range snap.Requests {
			info := pki.DescribeRequest(rq.DER)
			if !matches(q, rq.Name, rq.Comment, info.SubjectText) {
				continue
			}
			rows = append(rows, Row{ID: rq.ID, Cells: map[string]string{
				"name": rq.Name, "cn": info.CommonName, "signed": boolKey(rq.Signed), "key": ix.names[rq.KeyID],
				"sigalg": info.SigAlg, "date": rq.Date.UTC().Format("2006-01-02"), "comment": rq.Comment,
			}})
		}
	case "certs":
		var add func(c *db.Cert, depth int, parent int64)
		seen := map[int64]bool{}
		add = func(c *db.Cert, depth int, parent int64) {
			if seen[c.ID] {
				return
			}
			seen[c.ID] = true
			st := statusOf(c, ix.revs, snap, now)
			show := !(hideUnusable && st.Unusable) && matchesCert(q, c)
			if show {
				rows = append(rows, Row{ID: c.ID, Depth: depth, ParentID: parent, Unusable: st.Unusable, cert: c, status: st})
			}
			if !plain && q == "" {
				// Children of a row that is not shown move up to its place.
				idx, childDepth, childParent := len(rows)-1, depth, parent
				if show {
					childDepth, childParent = depth+1, c.ID
				}
				for _, ch := range ix.children[c.ID] {
					add(ch, childDepth, childParent)
				}
				if show {
					rows[idx].HasChildren = len(rows) > idx+1
				}
			}
		}
		for _, c := range snap.Certs {
			isRoot := c.IssuerID == 0 || c.IssuerID == c.ID || ix.certs[c.IssuerID] == nil
			if plain || q != "" || isRoot {
				add(c, 0, 0)
			}
		}
		// Issuer cycles would leave certificates unvisited; list them flat.
		for _, c := range snap.Certs {
			add(c, 0, 0)
		}
		if !plain && q == "" {
			treeGuides(rows)
		}
	case "templates":
		for _, t := range snap.Templates {
			cn := ""
			if t.Data != nil {
				cn = pki.CommonName(t.Data.Subject)
			}
			if !matches(q, t.Name, t.Comment, cn) {
				continue
			}
			rows = append(rows, Row{ID: t.ID, Cells: map[string]string{
				"name": t.Name, "cn": cn,
				"date": t.Date.UTC().Format("2006-01-02"), "comment": t.Comment,
			}})
		}
	case "crls":
		for _, c := range snap.CRLs {
			info := pki.DescribeCRL(c.DER)
			issuer := ix.names[c.IssuerID]
			if issuer == "" {
				issuer = info.IssuerText
			}
			if !matches(q, c.Name, c.Comment, issuer, info.IssuerText) {
				continue
			}
			row := Row{ID: c.ID, Cells: map[string]string{
				"name": c.Name, "issuer": issuer, "number": info.Number,
				"thisupdate": info.ThisUpdate.UTC().Format("2006-01-02"), "nextupdate": info.NextUpdate.UTC().Format("2006-01-02"),
				"revoked": strconv.Itoa(len(info.Entries)), "comment": c.Comment,
			}, Classes: map[string]string{}}
			if !info.NextUpdate.IsZero() && info.NextUpdate.Before(now) {
				row.Classes["nextupdate"] = "exp-red"
			}
			rows = append(rows, row)
		}
	}
	v := r.URL.Query()
	base, isPart := dbPath(ds.DBName)+tab, v.Has("parent")
	parent := queryID(v, "parent")
	switch {
	case isPart || len(rows) > listWhole && len(selected) == 0:
		rows = partOf(rows, parent, queryID(v, "after"), func(parent, after int64) string { return partURL(base, v, parent, after) })
	case len(rows) > listWhole:
		// The delete dialog without JavaScript: exactly what it deletes,
		// wherever that is in the list.
		var l []Row
		for _, row := range rows {
			if slices.Contains(selected, row.ID) {
				row.Depth, row.ParentID, row.HasChildren, row.Tree, row.Guides = 0, 0, false, false, nil
				l = append(l, row)
			}
		}
		rows = l
	}
	for i := range rows {
		if rows[i].cert != nil {
			certCells(&rows[i], ix, now)
		}
		rows[i].Selected = rows[i].More == nil && slices.Contains(selected, rows[i].ID)
	}
	p := &page{Title: "tab." + tab, Tab: tab, Data: map[string]any{
		"Columns": cols, "Rows": rows, "Q": r.URL.Query().Get("q"), "Plain": plain,
		"HideUnusable": hideUnusable, "Trashed": snap.Trashed, "Legacy": legacyKeys(snap, tab), "fragment": "rows",
		"Dialog": dialog, "Selected": len(selected),
	}}
	if r.Header.Get("HX-Target") != "rows" && !isPart {
		delete(p.Data, "fragment")
	}
	if isPart {
		p.Data["PartOf"], p.Data["Start"] = ix.names[parent], base+"?"+listView(v).Encode()
	}
	return p, true
}

// certCells makes the cells of a certificate's row.
func certCells(row *Row, ix *index, now time.Time) {
	c := row.cert
	notAfter := c.NotAfter.UTC().Format("2006-01-02")
	if noExpiry(c) {
		notAfter = "—"
	}
	row.Cells = map[string]string{
		"name": c.Name, "cn": pki.CommonName(c.Subject), "ca": boolKey(c.CA), "serial": c.Serial,
		"notbefore": c.NotBefore.UTC().Format("2006-01-02"), "notafter": notAfter,
		"status": row.status.Status, "key": ix.names[c.KeyID], "comment": c.Comment,
	}
	row.Classes = map[string]string{"notafter": row.status.After, "notbefore": row.status.Before}
	if c.Authority != nil && c.CA {
		row.Cells["crlexpire"] = c.Authority.CRLExpire.UTC().Format("2006-01-02")
		if c.Authority.CRLExpire.Year() == 9999 {
			row.Cells["crlexpire"] = "—"
		} else if c.Authority.CRLExpire.Before(now) {
			row.Classes["crlexpire"] = "exp-red"
		} else if c.Authority.CRLExpire.Add(-48 * time.Hour).Before(now) {
			row.Classes["crlexpire"] = "exp-yellow"
		}
	}
}

// detail is the data for an item page.
type detail struct {
	// Back is the item the page returns to instead of its list: a CRL's CA.
	Back       string
	History    []db.AuditEntry
	Item       db.Item
	Kind       string
	TypeKey    string
	Source     string
	Cert       *db.Cert
	CertInfo   *pki.CertInfo
	Status     certStatus
	Key        *db.Key
	KeyInfo    pki.PublicKeyInfo
	Request    *db.Request
	ReqInfo    *pki.RequestInfo
	CRL        *db.CRL
	CRLInfo    *pki.CRLInfo
	Template   *tmpl.Template
	TmplKeys   []string
	Subject    []pki.NameEntry
	Links      map[string]*link
	UsedBy     []usedRow
	IssuedRows []usedRow // a CA's issued certificates, or a part of them
	IssuedMore *moreRow  // the row that loads the rest
	CRLRows    []usedRow // a CA's revocation lists
	Entries    []crlEntry
	// action availability
	SSH        bool     // a key SSH can use
	PGP        bool     // a key with an OpenPGP certificate, or one that can get one
	Uses       []string // message keys of what a key serves: certificates, SSH, OpenPGP
	HasKey     bool
	KeyPrivate bool
	KeyOwnPass bool
	Self       bool
	HasIssuer  bool
	CanRenew   bool
	Templates  []link
	Reasons    []reasonChoice
	Now        string
	CADir      string   // a CA's folder on disk (published files)
	OCSP       string   // whether its OCSP requests are answered: ca.ocsp.<state>
	OCSPURLs   []string // where, one per base URL
	OCSPUntil  time.Time
	OCSPModes  []string
	AutoCRL    string   // a CA's automatic CRL signing: ca.autocrl.<state>
	CRLURLs    []string // a CA's published CRL, one per base URL
	CertURLs   []string // a CA's published certificate, one per base URL
	// keys: the header's overlays
	Export      *exportForm // the export dialog, nil when nothing can be exported
	Dialog      string      // the overlay open on load (?dialog=)
	DialogError string      // its error, a message key
	// row menus: the item's actions in a table
	P        string // prefix of the dialogs' and fields' ids
	ListBack string // the page of the table, where the actions return to
}

// usedRow is a certificate or request that uses a key.
type usedRow struct {
	ID        int64
	Name      string
	Kind      string // "cert", "request" or "crl"
	SubjectCN string
	IssuerCN  string
	NotAfter  time.Time
	NoExpiry  bool
	Status    certStatus
}

// itemDialogs are the overlays of a key or certificate page that ?dialog=
// can open.
var itemDialogs = map[string][]string{
	"key":      {"export", "rename", "password", "check", "delete"},
	"cert":     {"export", "rename", "delete", "revoke", "torequest", "crlnow", "ocsp", "caprops"},
	"request":  {"export", "rename", "delete"},
	"crl":      {"export", "rename", "delete"},
	"template": {"export", "rename", "delete"},
}

// hasDialog reports whether the page renders the dialog, so that an error
// moved into it is not lost.
func (d *detail) hasDialog(name string) bool {
	ca := d.Cert != nil && d.Cert.CA && d.Cert.Authority != nil
	switch name {
	case "export":
		return d.Export != nil
	case "password", "check":
		return d.Key != nil && d.Key.HasPrivate
	case "torequest":
		return d.KeyPrivate && d.KeyOwnPass
	case "crlnow", "ocsp":
		return ca && d.KeyPrivate && d.KeyOwnPass
	case "caprops":
		return ca
	case "revoke":
		return d.HasIssuer && d.Status.Revoked == nil
	}
	return true
}

// canOpen reports whether ?dialog= can open the dialog.
func (d *detail) canOpen(name string) bool {
	return slices.Contains(itemDialogs[d.Kind], name) && d.hasDialog(name)
}

// certRow describes a certificate for a table of related items.
func certRow(c *db.Cert, ix *index, snap *db.Snapshot, now time.Time) usedRow {
	u := usedRow{ID: c.ID, Name: ix.names[c.ID], Kind: "cert", SubjectCN: pki.CommonName(c.Subject),
		NotAfter: c.NotAfter, NoExpiry: noExpiry(c), Status: statusOf(c, ix.revs, snap, now)}
	if c.IssuerID == c.ID {
		u.IssuerCN = u.SubjectCN
	} else if ca := ix.certs[c.IssuerID]; ca != nil {
		u.IssuerCN = pki.CommonName(ca.Subject)
	}
	if u.IssuerCN == "" && c.IssuerID != c.ID {
		u.IssuerCN = ix.info(c).IssuerText
	}
	return u
}

// cnOf returns the last CN of a parsed name, or "".
func cnOf(name []pki.NameEntry) string {
	cn := ""
	for _, e := range name {
		if e.OID == "2.5.4.3" {
			cn = e.Value
		}
	}
	return cn
}

type link struct {
	ID   int64
	Name string
}

type crlEntry struct {
	pki.RevokedEntry
	Cert link
}

func (s *Server) item(w http.ResponseWriter, r *http.Request) {
	d, tab, ok := s.itemDetail(w, r)
	if !ok {
		return
	}
	d.History, _ = dbSession(r).Handle.AuditLog(r.Context(), d.Item.ID, 0, 50)
	p := &page{Title: "tab." + tab, Tab: tab, Data: map[string]any{"D": d}}
	q := r.URL.Query()
	if q.Has("issued") {
		p.Data["fragment"] = "issuedrows"
	}
	itemMessages(p, q)
	if dl := q.Get("dialog"); d.canOpen(dl) {
		d.Dialog, d.DialogError, p.Error = dl, p.Error, ""
	}
	s.render(w, r, http.StatusOK, "item", p)
}

// itemMenu answers with an item's actions and their dialogs, for the menu
// of its row in a table. ?back= is the table's page, where the actions
// return to; ?dialog= shows that dialog open with ?error= inside it.
func (s *Server) itemMenu(w http.ResponseWriter, r *http.Request) {
	d, tab, ok := s.itemDetail(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	d.P, d.ListBack = rowPrefix, rowBack(q.Get("back"), dbSession(r).DBName)
	p := &page{Tab: tab, Data: map[string]any{"D": d}}
	if dl := q.Get("dialog"); d.canOpen(dl) {
		itemMessages(p, q)
		d.Dialog, d.DialogError, p.Error = dl, p.Error, ""
	}
	s.render(w, r, http.StatusOK, "itemrowmenu", p)
}

// itemMessages takes the notice and the error of an item's action from
// the address it returned to.
func itemMessages(p *page, q url.Values) {
	switch n := q.Get("notice"); n {
	case "created", "saved", "keypw", "revoked", "unrevoked", "crlsigned", "ocspissued":
		p.Notice = "item.notice." + n
	case "deleted":
		p.Notice = "list.deleted.notice"
	}
	if e := q.Get("error"); strings.HasPrefix(e, "item.error.") || strings.HasPrefix(e, "keypw.error.") || strings.HasPrefix(e, "ca.error.") {
		p.Error = e
	}
}

// itemDetail reads the item a request names, and the tab it belongs to.
// Without one it has answered the request.
func (s *Server) itemDetail(w http.ResponseWriter, r *http.Request) (*detail, string, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return nil, "", false
	}
	ds := dbSession(r)
	snap, err := ds.Handle.Snapshot(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return nil, "", false
	}
	ix := newIndex(snap)
	d := &detail{Links: map[string]*link{}}
	lk := func(id int64) link { return link{ID: id, Name: ix.names[id]} }
	plk := func(id int64) *link { l := lk(id); return &l }
	tab := ""
	for _, k := range snap.Keys {
		if k.ID == id {
			d.Item, d.Kind, d.Key, tab = k.Item, "key", k, "keys"
			d.KeyInfo = pki.DescribePublicKey(k.Public)
			if pub, err := codec.ParsePublic(k.Public); err == nil {
				d.SSH = codec.SSHCompatible(pub)
				d.PGP = k.HasPrivate && !k.Token && (codec.PGPCompatible(pub, 4, false) || codec.PGPCompatible(pub, 6, false))
			}
			d.PGP = d.PGP || store.PGPOf(snap, id) != nil || store.PGPSubkeyOf(snap, id) != nil
			// Every stored key can be the key of a certificate or request.
			d.Uses = []string{"keyuse.cert"}
			if d.SSH {
				d.Uses = append(d.Uses, "keyuse.ssh")
			}
			if d.PGP {
				d.Uses = append(d.Uses, "keyuse.pgp")
			}
			now := time.Now()
			for _, c := range snap.Certs {
				if c.KeyID != id {
					continue
				}
				d.UsedBy = append(d.UsedBy, certRow(c, ix, snap, now))
			}
			for _, rq := range snap.Requests {
				if rq.KeyID == id {
					d.UsedBy = append(d.UsedBy, usedRow{ID: rq.ID, Name: ix.names[rq.ID], Kind: "request",
						SubjectCN: cnOf(pki.DescribeRequest(rq.DER).Subject)})
				}
			}
		}
	}
	for _, c := range snap.Certs {
		if c.ID == id {
			d.Item, d.Kind, d.Cert, tab = c.Item, "cert", c, "certs"
			d.CertInfo = ix.info(c)
			d.Subject = d.CertInfo.Subject
			d.Status = statusOf(c, ix.revs, snap, time.Now())
			if c.IssuerID != 0 && c.IssuerID != c.ID {
				d.Links["issuer"] = plk(c.IssuerID)
			}
			if c.KeyID != 0 {
				d.Links["key"] = plk(c.KeyID)
			}
			if c.Authority != nil && c.Authority.TemplateID != 0 {
				d.Links["template"] = plk(c.Authority.TemplateID)
			}
			if c.CA && c.Authority != nil {
				d.CADir, _ = ds.Handle.CADir(c.Authority.UUID)
				d.CRLURLs, d.CertURLs = s.store.PublishedURLs(c)
				d.OCSP, d.OCSPModes = s.ocspState(ds.DBName, snap, c), db.OCSPModes
				if d.OCSP == string(store.OCSPReady) || d.OCSP == string(store.OCSPPending) {
					d.OCSPURLs = s.store.OCSPURLs()
				}
				if r := store.OCSPResponderOf(snap, c, time.Now()); r != nil && d.OCSP != string(store.OCSPOff) {
					d.OCSPUntil = r.NotAfter
				}
				d.AutoCRL = "ca.autocrl." + string(store.AutoCRLState(snap, c))
				if cfg, ok := s.store.ConfiguredDB(ds.DBName); (!ok || !cfg.Background) && d.AutoCRL == "ca.autocrl.on" {
					d.AutoCRL = "ca.autocrl.nobg"
				}
			}
			now := time.Now()
			issued := ix.children[c.ID]
			if q := r.URL.Query(); len(issued) > listWhole || q.Has("issued") {
				from, to := nextPart(len(issued), func(i int) int64 { return issued[i].ID }, queryID(q, "issued"))
				if to < len(issued) {
					d.IssuedMore = &moreRow{Shown: to, Total: len(issued),
						URL: fmt.Sprintf("%sitem/%d?issued=%d#issued", dbPath(ds.DBName), id, issued[to-1].ID)}
				}
				issued = issued[from:to]
			}
			for _, ch := range issued {
				d.IssuedRows = append(d.IssuedRows, certRow(ch, ix, snap, now))
			}
			caCN := cnOf(d.CertInfo.Subject)
			for _, crl := range snap.CRLs {
				if crl.IssuerID == c.ID {
					info := pki.DescribeCRL(crl.DER)
					d.CRLRows = append(d.CRLRows, usedRow{ID: crl.ID, Name: ix.names[crl.ID], Kind: "crl",
						IssuerCN: caCN, NotAfter: info.NextUpdate})
				}
			}
		}
	}
	for _, rq := range snap.Requests {
		if rq.ID == id {
			d.Item, d.Kind, d.Request, tab = rq.Item, "request", rq, "requests"
			d.ReqInfo = pki.DescribeRequest(rq.DER)
			d.Subject = d.ReqInfo.Subject
			if rq.KeyID != 0 {
				d.Links["key"] = plk(rq.KeyID)
			}
		}
	}
	for _, c := range snap.CRLs {
		if c.ID == id {
			// Revocation lists belong to their CA's certificate.
			d.Item, d.Kind, d.CRL, tab = c.Item, "crl", c, "certs"
			d.CRLInfo = pki.DescribeCRL(c.DER)
			if c.IssuerID != 0 {
				d.Links["issuer"] = plk(c.IssuerID)
				for _, ca := range snap.Certs {
					if ca.ID == c.IssuerID {
						d.Back = dbPath(ds.DBName) + "item/" + strconv.FormatInt(ca.ID, 10)
					}
				}
			}
			bySerial := map[string]int64{}
			for _, cert := range snap.Certs {
				if cert.IssuerID == c.IssuerID {
					bySerial[cert.Serial] = cert.ID
				}
			}
			for _, e := range d.CRLInfo.Entries {
				ce := crlEntry{RevokedEntry: e}
				if cid, ok := bySerial[e.Serial]; ok {
					ce.Cert = lk(cid)
				}
				d.Entries = append(d.Entries, ce)
			}
		}
	}
	for _, t := range snap.Templates {
		if t.ID == id {
			d.Item, d.Kind, tab = t.Item, "template", "templates"
			// The CAs that issue with this template by default.
			now := time.Now()
			for _, c := range snap.Certs {
				if c.Authority != nil && c.Authority.TemplateID == t.ID {
					d.UsedBy = append(d.UsedBy, certRow(c, ix, snap, now))
				}
			}
			if tp := t.Data; tp != nil {
				d.Template = tp
				d.Subject, _ = pki.ParseName(tp.Subject)
				for k := range tp.Settings {
					d.TmplKeys = append(d.TmplKeys, k)
				}
				sort.Strings(d.TmplKeys)
			}
		}
	}
	if d.Kind == "" {
		s.render(w, r, http.StatusNotFound, "error", &page{Title: "error.title", Error: "error.notfound"})
		return nil, "", false
	}
	d.Source = "source." + db.SourceName(d.Item.Source)
	if f, ok := s.exportForm(r, snap, []int64{id}); ok {
		d.Export = f
	}
	if d.Cert != nil && d.Cert.KeyID != 0 {
		d.HasKey = true
		if k := ix.keys[d.Cert.KeyID]; k != nil {
			d.KeyPrivate = k.HasPrivate
			d.KeyOwnPass = k.Protection == db.ProtPassword
		}
	}
	if d.Request != nil && d.Request.KeyID != 0 {
		d.HasKey = true
	}
	if d.Cert != nil {
		signer := d.Cert
		if d.Cert.IssuerID != d.Cert.ID {
			signer = ix.certs[d.Cert.IssuerID]
		}
		d.Self = d.Cert.IssuerID == d.Cert.ID
		d.HasIssuer = d.Cert.IssuerID != 0 && !d.Self && signer != nil
		if signer != nil {
			if k := ix.keys[signer.KeyID]; k != nil && k.HasPrivate {
				d.CanRenew = true
			}
		}
		for _, t := range snap.Templates {
			d.Templates = append(d.Templates, link{t.ID, t.Name})
		}
		d.Reasons = reasonChoices()
		d.Now = nowLocal()
	}
	return d, tab, true
}

// checkKey decrypts a private key in memory and checks it against the
// public key. Keys with their own password take a password from the form;
// it is used once and never stored.
func (s *Server) checkKey(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	snap, err := ds.Handle.Snapshot(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var key *db.Key
	for _, k := range snap.Keys {
		if k.ID == id && k.HasPrivate {
			key = k
		}
	}
	res := map[string]any{"ID": id, "fragment": "keycheck"}
	p := &page{Data: res}
	if key == nil {
		res["Result"] = "keycheck.nokey"
		s.render(w, r, http.StatusOK, "item", p)
		return
	}
	res["OwnPass"] = key.Protection == db.ProtPassword
	limitKey := ds.ID
	if s.keyLimit.Blocked(limitKey) {
		res["Result"] = "keycheck.ratelimit"
		s.render(w, r, http.StatusTooManyRequests, "item", p)
		return
	}
	if key.Protection == db.ProtToken {
		res["Result"] = "keycheck.token"
		s.render(w, r, http.StatusOK, "item", p)
		return
	}
	var pw []byte
	if key.Protection == db.ProtPassword {
		pw = []byte(r.PostFormValue("password"))
		defer clear(pw)
	}
	algo, ok, err := ds.Handle.CheckKey(r.Context(), key, ds.Keyring(), pw)
	switch {
	case errors.Is(err, store.ErrNeedKeyPassword):
		s.keyLimit.Fail(limitKey)
		res["Result"] = "keycheck.wrongpass"
	case err != nil:
		res["Result"] = "keycheck.error"
		res["Detail"] = err.Error()
	default:
		if ok {
			res["Result"] = "keycheck.ok"
		} else {
			res["Result"] = "keycheck.mismatch"
		}
		res["Algorithm"] = algo
	}
	s.render(w, r, http.StatusOK, "item", p)
}

var hashLabels = func() map[string]string {
	m := map[string]string{}
	for _, h := range pki.HashChoices {
		m[h] = "hash." + h
	}
	return m
}()

var serialLens = []string{"64", "72", "80", "88", "96", "104", "112", "120", "128", "136", "144", "152", "160"}

var optionKeys = []struct {
	key, label, def, kind string
	choices               []string
	units                 string
}{
	{"expert", "opt.expert", "no", "bool", nil, ""},
	{"default_hash", "opt.default_hash", store.DefaultHash, "select", pki.HashChoices, ""},
	{"mandatory_dn", "opt.mandatory_dn", "", "text", nil, ""},
	{"explicit_dn", "opt.explicit_dn", "C,ST,L,O,OU,CN,emailAddress", "text", nil, ""},
	{"adapt_explicit_subj", "opt.adapt_explicit_subj", "no", "bool", nil, ""},
	{"string_opt", "opt.string_opt", "MASK:0x2002", "select", []string{"MASK:0x2002", "utf8only", "pkix", "nombstr", "default"}, ""},
	{"serial_len", "opt.serial_len", strconv.Itoa(store.DefaultSerialLen), "select", serialLens, ""},
	{"cert_expiry", "opt.cert_expiry", "80%", "expiry", nil, "%DW"},
	{"ical_expiry", "opt.ical_expiry", "1W", "expiry", nil, "DW"},
	{"pkcs12_enc_algo", "opt.pkcs12_enc_algo", codec.PKCS12Algorithms[0], "select", codec.PKCS12Algorithms, ""},
	{"pkcs12_iterations", "opt.pkcs12_iterations", strconv.Itoa(codec.PKCS12Iterations), "number", nil, ""},
	{"disable_netscape", "opt.disable_netscape", "no", "bool", nil, ""},
	{"no_expire_colors", "opt.no_expire_colors", "no", "bool", nil, ""},
	{"backup_keep", "opt.backup_keep", strconv.Itoa(store.DefaultBackupKeep), "number", nil, ""},
	{"backup_days", "opt.backup_days", strconv.Itoa(store.DefaultBackupDays), "number", nil, ""},
	{"crl_days_root", "opt.crl_days_root", strconv.Itoa(db.DefaultCRLDaysRoot), "number", nil, ""},
	{"crl_days_sub", "opt.crl_days_sub", strconv.Itoa(db.DefaultCRLDaysSub), "number", nil, ""},
	{"hide_unusable", "opt.hide_unusable", "no", "bool", nil, ""},
	{"translate_dn", "opt.translate_dn", "no", "bool", nil, ""},
	{"suppress_messages", "opt.suppress_messages", "no", "bool", nil, ""},
}

// optionRanges are the bounds of the "number" options.
var optionRanges = map[string][2]int{
	"pkcs12_iterations": {codec.PKCS12MinIterations, codec.PKCS12MaxIterations},
	"backup_keep":       {1, store.MaxBackupKeep},
	"backup_days":       {0, store.MaxBackupDays},
	"crl_days_root":     {1, db.MaxCRLDays},
	"crl_days_sub":      {1, db.MaxCRLDays},
}

// tabOf returns the list tab an item belongs to.
func tabOf(snap *db.Snapshot, id int64) string {
	for _, k := range snap.Keys {
		if k.ID == id {
			return "keys"
		}
	}
	for _, r := range snap.Requests {
		if r.ID == id {
			return "requests"
		}
	}
	for _, c := range snap.CRLs {
		if c.ID == id {
			return "crls"
		}
	}
	for _, t := range snap.Templates {
		if t.ID == id {
			return "templates"
		}
	}
	return "certs"
}

// legacyKeys counts the keys with their own password still in the
// imported form, shown on the key list.
func legacyKeys(snap *db.Snapshot, tab string) int {
	if tab != "keys" {
		return 0
	}
	n := 0
	for _, k := range snap.Keys {
		if k.Legacy {
			n++
		}
	}
	return n
}
