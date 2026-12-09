package web

import (
	"crypto/x509"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/mailsvb/openkca/internal/codec"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/store"
)

// importReview is what the review overlay of a checked import shows: the
// files, and one card per item found, described for its kind.
type importReview struct {
	Icon         string // the icon of the items' kind; "upload" for a mix
	Title        string // the file name, "N files" or "Pasted text"
	Files        []*pendingFile
	NeedPassword bool
	Items        []importItem
	Found        int // items found
	Exists       int // of them already in the database (or twice in the import)
	New          int // of them that can be imported
}

// importItem is one item of the review.
type importItem struct {
	Index      int    // its position in the plans: the form's sel and name.N
	Kind       string // key, request, cert, crl or template
	Icon       string
	Name, File string
	Action     string // store.Import*
	Existing   string // the stored item it matches, "" for none
	Locked     bool   // cannot be imported (exists already)
	Subject    string
	Issuer     string // certificates: the issuer's common name; "" when self-signed
	SelfSigned bool
	Facts      []importFact
	Chips      []string
	Band       *importBand
}

// importFact is one tile of an item: a message key and its value.
type importFact struct {
	Label string
	Value string
	Title string // the full value, when Value is shortened
	Mono  bool
	State string // "ok", "bad" or ""
}

// importBand is a time span: a certificate's validity or a CRL's update
// interval. State is valid, soon, expired, future, noexpiry, current or
// overdue; Note says how soon, for "soon".
type importBand struct {
	From, To   string
	FromL, ToL string // message keys of the two ends
	Duration   string
	State      string
	Note       string
}

// importErrors are the import errors a page may show.
var importErrors = map[string]bool{"importitems.error.nofile": true, "importitems.error.toolarge": true,
	"importitems.error.noselection": true, "importitems.error.failed": true}

var kindIcons = map[string]string{"key": "keys", "request": "requests", "cert": "certs", "crl": "crls", "template": "templates"}

// reviewOf describes a pending import for the review overlay.
func (s *Server) reviewOf(r *http.Request, pi *pendingImport) *importReview {
	pr := s.printer(r)
	pi.mu.Lock()
	defer pi.mu.Unlock()
	rv := &importReview{Files: pi.files}
	for _, f := range pi.files {
		rv.NeedPassword = rv.NeedPassword || f.Result.NeedPassword
	}
	switch {
	case len(pi.files) == 1 && pi.files[0].Name != "":
		rv.Title = pi.files[0].Name
	case len(pi.files) == 1:
		rv.Title = pr.T("importitems.pasted.title")
	default:
		rv.Title = pr.T("importitems.files.n", len(pi.files))
	}
	now := time.Now()
	for i, p := range pi.plans {
		it := s.importItemOf(pr.T, i, p, now)
		rv.Found++
		if it.Locked {
			rv.Exists++
		} else {
			rv.New++
		}
		if rv.Icon == "" {
			rv.Icon = it.Icon
		} else if rv.Icon != it.Icon {
			rv.Icon = "upload"
		}
		rv.Items = append(rv.Items, it)
	}
	if rv.Icon == "" {
		rv.Icon = "upload"
	}
	return rv
}

func (s *Server) importItemOf(t func(string, ...any) string, i int, p store.ImportPlan, now time.Time) importItem {
	o := p.Object
	it := importItem{Index: i, Kind: typeKinds[o.Type], Name: o.Name, File: o.File, Action: p.Action,
		Locked: p.Action == store.ImportExists}
	if it.File == "" {
		it.File = t("importitems.pasted")
	}
	it.Icon = kindIcons[it.Kind]
	if p.Existing != nil {
		it.Existing = p.Existing.Name
	}
	switch o.Type {
	case db.TypeCert:
		certItem(t, &it, o, now)
	case db.TypeKey:
		keyItem(t, &it, o)
	case db.TypeRequest:
		requestItem(t, &it, o)
	case db.TypeCRL:
		crlItem(t, &it, o, now)
	case db.TypeTemplate:
		templateItem(t, &it, o)
	}
	return it
}

func certItem(t func(string, ...any) string, it *importItem, o codec.Object, now time.Time) {
	info := pki.DescribeCert(o.DER)
	it.Subject = info.SubjectText
	it.SelfSigned = info.IssuerText == info.SubjectText
	if !it.SelfSigned {
		it.Issuer = info.IssuerText
		if c, err := x509.ParseCertificate(o.DER); err == nil {
			if cn := pki.CommonName(c.RawIssuer); cn != "" {
				it.Issuer = cn
			}
		}
	}
	kind := t("importitems.fact.endentity")
	if ca, pathLen := pki.CAPathLen(o.DER); ca {
		kind = t("importitems.fact.ca")
		if pathLen >= 0 {
			kind = t("importitems.fact.ca.pathlen", pathLen)
		}
	}
	it.Facts = []importFact{
		{Label: "importitems.fact.key", Value: keyInfoText(info.PublicKey)},
		{Label: "importitems.fact.type", Value: kind},
		{Label: "importitems.fact.serial", Value: info.Serial, Mono: true},
	}
	it.Band = &importBand{FromL: "cert.notbefore", ToL: "confirm.notafter", From: info.NotBefore.UTC().Format("2006-01-02 15:04")}
	switch {
	case info.NoExpiry:
		it.Band.To, it.Band.Duration, it.Band.State = "—", t("cert.noexpiry"), "noexpiry"
	default:
		it.Band.To = info.NotAfter.UTC().Format("2006-01-02 15:04")
		it.Band.Duration = durationText(t, info.NotBefore, info.NotAfter)
		switch left := info.NotAfter.Sub(now); {
		case now.Before(info.NotBefore):
			it.Band.State = "future"
		case left < 0:
			it.Band.State = "expired"
		case left < 30*24*time.Hour:
			it.Band.State, it.Band.Note = "soon", t("importitems.band.days", int(left.Hours()/24))
		default:
			it.Band.State = "valid"
		}
	}
	it.Chips = extChips(info.Extensions, "2.5.29.17", "2.5.29.37")
}

func keyItem(t func(string, ...any) string, it *importItem, o codec.Object) {
	pk := pki.DescribePublicKey(o.DER)
	priv := importFact{Label: "importitems.fact.private", Value: t("importitems.fact.private.no")}
	if o.Private != nil {
		priv.Value, priv.State = t("importitems.fact.private.yes"), "ok"
	}
	it.Facts = []importFact{
		{Label: "importitems.fact.algorithm", Value: keyInfoText(pk)},
		priv,
		{Label: "importitems.fact.fingerprint", Value: pk.SHA256, Title: pk.SHA256, Mono: true},
	}
	if o.PGPFingerprint != "" {
		it.Facts = append(it.Facts, importFact{Label: "importitems.fact.pgp", Value: o.PGPFingerprint, Mono: true})
	}
}

func requestItem(t func(string, ...any) string, it *importItem, o codec.Object) {
	info := pki.DescribeRequest(o.DER)
	it.Subject = info.SubjectText
	sig := importFact{Label: "importitems.fact.signature", Value: t("importitems.fact.sig.bad"), State: "bad"}
	if info.SignatureOK {
		sig.Value, sig.State = t("importitems.fact.sig.ok"), "ok"
	}
	it.Facts = []importFact{
		{Label: "importitems.fact.key", Value: keyInfoText(info.PublicKey)},
		sig,
		{Label: "importitems.fact.sigalg", Value: info.SigAlg},
	}
	it.Chips = extChips(info.Extensions, "2.5.29.17", "2.5.29.37")
}

func crlItem(t func(string, ...any) string, it *importItem, o codec.Object, now time.Time) {
	info := pki.DescribeCRL(o.DER)
	it.Issuer = info.IssuerText
	num := info.Number
	if num == "" {
		num = "—"
	}
	it.Facts = []importFact{
		{Label: "importitems.fact.number", Value: num, Mono: true},
		{Label: "importitems.fact.revoked", Value: strconv.Itoa(len(info.Entries))},
		{Label: "importitems.fact.sigalg", Value: info.SigAlg},
	}
	it.Band = &importBand{FromL: "importitems.band.thisupdate", ToL: "importitems.band.nextupdate",
		From: info.ThisUpdate.UTC().Format("2006-01-02 15:04"), To: "—", State: "current"}
	if !info.NextUpdate.IsZero() {
		it.Band.To = info.NextUpdate.UTC().Format("2006-01-02 15:04")
		it.Band.Duration = durationText(t, info.ThisUpdate, info.NextUpdate)
		if now.After(info.NextUpdate) {
			it.Band.State = "overdue"
		}
	}
}

func templateItem(t func(string, ...any) string, it *importItem, o codec.Object) {
	if o.Template == nil {
		return
	}
	if entries, err := pki.ParseName(o.Template.Subject); err == nil {
		for _, e := range entries {
			it.Chips = append(it.Chips, e.Short+"="+e.Value)
		}
	}
	spec, v := o.Template.Spec(), o.Template.Validity()
	kind := "—"
	switch spec.CA {
	case 1:
		kind = t("importitems.fact.ca")
	case 2:
		kind = t("importitems.fact.endentity")
	}
	valid := "—"
	switch {
	case v.NoExpiry:
		valid = t("cert.noexpiry")
	case v.N > 0 && v.Unit >= 0 && v.Unit < len(unitByIndex):
		valid = validityText(t, validity{v.N, unitByIndex[v.Unit]})
	}
	var ku []string
	for i, n := range pki.KeyUsageNames {
		if spec.KeyUse&(1<<i) != 0 {
			ku = append(ku, n)
		}
	}
	use := "—"
	if len(ku) > 0 {
		use = strings.Join(ku, ", ")
	}
	it.Facts = []importFact{
		{Label: "importitems.fact.validity", Value: valid},
		{Label: "importitems.fact.type", Value: kind},
		{Label: "importitems.fact.keyusage", Value: use},
	}
	for _, e := range spec.EKU {
		it.Chips = append(it.Chips, e)
	}
	for _, a := range strings.Split(spec.SubAltName, ",") {
		if a = strings.TrimSpace(a); a != "" {
			it.Chips = append(it.Chips, a)
		}
	}
}

// extChips are the values of the given extensions, in their order.
func extChips(exts []pki.Extension, oids ...string) []string {
	var out []string
	for _, oid := range oids {
		for _, e := range exts {
			if e.OID == oid {
				out = append(out, e.Lines...)
			}
		}
	}
	return out
}
