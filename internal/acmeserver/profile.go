package acmeserver

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/store"
	"github.com/mailsvb/openkca/internal/tmpl"
)

// Profiles (draft-ietf-acme-profiles) let a client choose the CA and the
// lifetime of its certificate. A connector with a single one does not
// mention it: it behaves like a server without the extension.

func (q *request) hasProfiles() bool { return len(q.c.Profiles) > 1 }

// usable reports whether a CA can sign now.
func (q *request) usable(caID int64) bool { return store.CAProblem(q.snap, caID, q.h.now()) == "" }

// profiles describes what clients can choose from, by name: the profiles
// whose CA can sign.
func (q *request) profiles() map[string]string {
	out := map[string]string{}
	for _, p := range q.c.Profiles {
		if q.usable(p.CAID) {
			out[p.Name] = "data:text/plain;charset=utf-8," + url.PathEscape(describeProfile(p, q.cert(p.CAID)))
		}
	}
	return out
}

// describeProfile is what clients show to their users. It names the CA as
// its certificate does, not as the database does.
func describeProfile(p db.ACMEProfile, ca *db.Cert) string {
	unit := map[int]string{tmpl.Hours: "hour", tmpl.Days: "day", tmpl.Months: "month", tmpl.Years: "year"}[p.Validity.Unit]
	if p.Validity.N != 1 {
		unit += "s"
	}
	s := fmt.Sprintf("Valid for %d %s", p.Validity.N, unit)
	if c, err := pki.ParseCertificate(ca.DER); err == nil {
		for _, a := range pki.NameAttrs(c.RawSubject) {
			if a.Name == "CN" && a.Value != "" {
				return s + ", issued by " + a.Value
			}
		}
	}
	return s
}

// profile finds the profile for a new order that asks for name, "" for
// none. A binding key may limit its accounts to some profiles: then the
// default is the only one they may use, if it is not the connector's.
func (q *request) profile(name string) (*db.ACMEProfile, error) {
	def := q.c.DefaultProfile()
	if def == nil {
		return nil, unavailable()
	}
	if allowed := q.account.EABProfiles; len(allowed) > 0 {
		switch {
		case name != "" && q.hasProfiles():
			if !slices.Contains(allowed, name) {
				return nil, invalidProfile("the binding key of the account does not allow the profile %q, but %s", name, strings.Join(allowed, ", "))
			}
		case slices.Contains(allowed, def.Name):
		case len(allowed) == 1 && q.hasProfiles():
			name = allowed[0]
		default:
			return nil, invalidProfile("the binding key of the account does not allow the default profile: ask for one of %s", strings.Join(allowed, ", "))
		}
	}
	if name == "" || !q.hasProfiles() {
		if !q.usable(def.CAID) {
			return nil, unavailable()
		}
		return def, nil
	}
	for i := range q.c.Profiles {
		if p := &q.c.Profiles[i]; p.Name == name && q.usable(p.CAID) {
			return p, nil
		}
	}
	return nil, invalidProfile("this server does not offer the profile %q", name)
}

func invalidProfile(format string, a ...any) *problem {
	return fail(http.StatusBadRequest, "invalidProfile", format, a...)
}
