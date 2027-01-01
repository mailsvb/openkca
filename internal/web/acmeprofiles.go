package web

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mailsvb/openkca/internal/acme"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/issuance"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/store"
	"github.com/mailsvb/openkca/internal/tmpl"
)

// The profiles of an ACME connector: a tab each in the section "Issuing
// CA" of its form. Every tab is sent with the form; adding, removing and
// (without JavaScript) changing to one shows the form again.

// profileTab is a profile in the form.
type profileTab struct {
	Index  int
	Prefix string // of the field names
	P      db.ACMEProfile
	Unit   string // of the lifetime: "h", "d", "m", "y"
	CAs    []choice
	Active bool
}

// periodUnits are the units a lifetime can have, with their message keys.
var periodUnits = []struct{ Value, Label string }{{"h", "unit.hours"}, {"d", "unit.days"}, {"m", "unit.months"}, {"y", "unit.years"}}

// newProfile is what a new tab holds: the newest CA a connector can use and
// 90 days.
func newProfile(snap *db.Snapshot, now time.Time) db.ACMEProfile {
	p := db.ACMEProfile{Validity: defaultACMELifetime}
	if cas := store.ConnectorCAs(snap, now); len(cas) > 0 {
		p.CAID = cas[len(cas)-1].ID
	}
	return p
}

var defaultACMELifetime = acme.Default().Profile.Validity

// parseProfiles reads the tabs; a form without them keeps the ones of f.
func (f *connectorForm) parseProfiles(r *http.Request) {
	g := r.PostFormValue
	n, err := strconv.Atoi(g("p.count"))
	if err != nil {
		return
	}
	f.Tab, _ = strconv.Atoi(g("p.tab"))
	def, _ := strconv.Atoi(g("p.default"))
	f.Profiles = nil
	for i := range max(1, min(n, store.MaxProfiles)) {
		k := "p." + strconv.Itoa(i) + "."
		p := db.ACMEProfile{Name: strings.TrimSpace(g(k + "name")), Default: i == def}
		p.CAID, _ = strconv.ParseInt(g(k+"ca"), 10, 64)
		p.Validity.N, _ = strconv.Atoi(strings.TrimSpace(g(k + "n")))
		p.Validity.Unit = unitIndex(g(k + "unit"))
		if s := strings.TrimSpace(g(k + "renew")); s != "" {
			if p.RenewPercent, err = strconv.Atoi(s); err != nil || p.RenewPercent == 0 {
				p.RenewPercent = -1 // refused
			}
		}
		f.Profiles = append(f.Profiles, p)
	}
	f.fixProfiles()
}

// fixProfiles keeps the open tab inside the list and one profile the
// default: the first one when there is none (any more).
func (f *connectorForm) fixProfiles() {
	f.Tab = max(0, min(f.Tab, len(f.Profiles)-1))
	if len(f.Profiles) > 0 && !slices.ContainsFunc(f.Profiles, func(p db.ACMEProfile) bool { return p.Default }) {
		f.Profiles[0].Default = true
	}
}

// profileAction does what a button of the tabs asks for; false for any
// other button.
func (f *connectorForm) profileAction(action string, snap *db.Snapshot) bool {
	if f.Type != db.ConnectorACME {
		return false
	}
	name, arg, _ := strings.Cut(action, "-")
	i, err := strconv.Atoi(arg)
	switch {
	case action == "addprofile":
		if len(f.Profiles) < store.MaxProfiles {
			f.Profiles = append(f.Profiles, newProfile(snap, time.Now()))
		}
		f.Tab, f.Focus = len(f.Profiles)-1, "name"
	case err != nil || i < 0 || i >= len(f.Profiles):
		return false
	case name == "tab":
		f.Tab = i
	case name == "rmprofile":
		if len(f.Profiles) > 1 {
			f.Profiles = slices.Delete(slices.Clone(f.Profiles), i, i+1)
		}
		if f.Tab >= i && f.Tab > 0 {
			f.Tab--
		}
		f.Focus = "tab"
	default:
		return false
	}
	f.fixProfiles()
	return true
}

// checkProfiles reports what is wrong with the profiles and opens the tab of
// the first problem.
func (f *connectorForm) checkProfiles(t func(string, ...any) string, snap *db.Snapshot) (problems []string) {
	first := -1
	add := func(i int, s string) {
		if first < 0 || i < first {
			first = i
		}
		problems = append(problems, s)
	}
	for _, e := range store.CheckProfiles(f.Profiles) {
		add(e.Index, e.Reason)
	}
	for i, p := range f.Profiles {
		if store.CAProblem(snap, p.CAID, time.Now()) != "" {
			name := p.Name
			if name == "" {
				name = strconv.Itoa(i + 1)
			}
			add(i, t("connector.err.profileca", name))
		}
	}
	if first >= 0 {
		f.Tab = first
	}
	return problems
}

// caChoices lists the CAs a connector can use, with their keys, and own,
// if it is not among them.
func caChoices(t func(string, ...any) string, snap *db.Snapshot, own int64) []choice {
	label := func(c *db.Cert) string {
		x, err := pki.ParseCertificate(c.DER)
		if err != nil {
			return c.Name
		}
		return c.Name + " · " + describeKey(x.RawSubjectPublicKeyInfo)
	}
	var out []choice
	for _, c := range store.ConnectorCAs(snap, time.Now()) {
		out = append(out, choice{ID: c.ID, Label: label(c), Weak: weakKey(c)})
	}
	if slices.ContainsFunc(out, func(c choice) bool { return c.ID == own }) {
		return out
	}
	if ca := certByID(snap, own); ca != nil {
		return append(out, choice{ID: own, Label: label(ca), Note: "unusable", Weak: weakKey(ca)})
	}
	return append(out, choice{ID: own, Label: t("connector.ca.none")})
}

// weakKey reports whether a CA's key is weaker than it should be today.
func weakKey(c *db.Cert) bool {
	x, err := pki.ParseCertificate(c.DER)
	return err == nil && pki.DescribePublicKey(x.RawSubjectPublicKeyInfo).Weak()
}

// weakCAs names the CAs of a connector with a weak key, each once.
func weakCAs(snap *db.Snapshot, c *db.Connector) string {
	return caNames(snap, c, weakKey)
}

func (f *connectorForm) profileTabs(t func(string, ...any) string, snap *db.Snapshot) []profileTab {
	var out []profileTab
	for i, p := range f.Profiles {
		out = append(out, profileTab{Index: i, Prefix: "p." + strconv.Itoa(i) + ".", P: p, Unit: unitByIndex[p.Validity.Unit],
			CAs: caChoices(t, snap, p.CAID), Active: i == f.Tab})
	}
	return out
}

// typedURLs reports whether the extensions name CRL, OCSP or CA addresses
// typed by hand while the profiles have different CAs: such an address
// belongs to one of them.
func typedURLs(rules issuance.Rules, l []db.ACMEProfile) bool {
	e := rules.Profile.Ext
	if strings.TrimSpace(e.CRLDist)+strings.TrimSpace(e.AuthInfAcc) == "" {
		return false
	}
	return slices.ContainsFunc(l, func(p db.ACMEProfile) bool { return p.CAID != l[0].CAID })
}

// noKeyID reports whether certificates get no authority key identifier. The
// ID a client asks for renewal information with has it (RFC 9773, 4.1).
func noKeyID(rules issuance.Rules) bool {
	e := rules.Profile.Ext
	return !e.AuthKey && !strings.Contains(e.AdvExt, "authorityKeyIdentifier")
}

// profileView is a profile on the connector's page.
type profileView struct {
	db.ACMEProfile
	CA       *db.Cert // nil when it is missing or in the trash
	Lifetime string
	Problem  string // see store.CAProblem
}

func profileViews(t func(string, ...any) string, snap *db.Snapshot, c *db.Connector) []profileView {
	var out []profileView
	for _, p := range c.Profiles {
		out = append(out, profileView{ACMEProfile: p, CA: certByID(snap, p.CAID), Lifetime: lifetimeText(t, p.Validity),
			Problem: store.CAProblem(snap, p.CAID, time.Now())})
	}
	return out
}

func lifetimeText(t func(string, ...any) string, v tmpl.Validity) string {
	return validityText(t, validity{v.N, unitByIndex[v.Unit]})
}

// connectorCAs names the CAs of a connector, each once.
func connectorCAs(snap *db.Snapshot, c *db.Connector) string {
	return caNames(snap, c, func(*db.Cert) bool { return true })
}

// caNames names those of a connector's CAs that which picks, each once.
func caNames(snap *db.Snapshot, c *db.Connector, which func(*db.Cert) bool) string {
	ids := []int64{c.CAID}
	if c.Type == db.ConnectorACME {
		ids = nil
		for _, p := range c.Profiles {
			ids = append(ids, p.CAID)
		}
	}
	var names []string
	for _, id := range ids {
		if ca := certByID(snap, id); ca != nil && which(ca) && !slices.Contains(names, ca.Name) {
			names = append(names, ca.Name)
		}
	}
	return strings.Join(names, ", ")
}

// stoppedProfiles names the profiles of a working connector whose CA cannot
// sign.
func stoppedProfiles(snap *db.Snapshot, c *db.Connector) string {
	var names []string
	for _, p := range c.Profiles {
		if store.CAProblem(snap, p.CAID, time.Now()) != "" {
			names = append(names, p.Name)
		}
	}
	return strings.Join(names, ", ")
}
