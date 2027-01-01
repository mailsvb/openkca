package store

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/tmpl"
)

var labelRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// reservedLabels are EST operation names: a label must not be mistaken for
// one (RFC 7030, 3.2.2).
var reservedLabels = []string{"cacerts", "simpleenroll", "simplereenroll", "fullcmc", "serverkeygen", "csrattrs"}

// ValidConnectorLabel reports whether label can name a connector's URL
// path: lower case letters, digits and dashes, not an EST operation.
func ValidConnectorLabel(label string) bool {
	return labelRE.MatchString(label) && !slices.Contains(reservedLabels, label)
}

// Connector CA problems, for CAProblem.
const (
	ConnCAMissing = "ca_missing" // none chosen, deleted or in the trash
	ConnCANotCA   = "ca_not_ca"  // not a CA certificate
	ConnCAExpired = "ca_expired" // expired or not yet valid
	ConnCARevoked = "ca_revoked" // it or a CA above it is revoked
	ConnCABlocked = "ca_blocked" // its key is on the list of blocked keys
	ConnCAKey     = "ca_key"     // the key is not sealed with the database keyring
)

// ConnectorCAProblem reports why a connector cannot issue without anyone
// logged in at now, "" when it can. An ACME connector can while one of its
// profiles can; otherwise it is the problem of the default one's CA.
func ConnectorCAProblem(snap *db.Snapshot, c *db.Connector, now time.Time) string {
	if c.Type != db.ConnectorACME {
		return CAProblem(snap, c.CAID, now)
	}
	problem := ConnCAMissing
	for _, p := range c.Profiles {
		s := CAProblem(snap, p.CAID, now)
		if s == "" {
			return ""
		}
		if p.Default {
			problem = s
		}
	}
	return problem
}

// CAProblem reports why a connector cannot sign with the CA at now, ""
// when it can.
func CAProblem(snap *db.Snapshot, caID int64, now time.Time) string {
	ca := findCert(snap, caID)
	switch {
	case caID == 0 || ca == nil:
		return ConnCAMissing
	case !ca.CA:
		return ConnCANotCA
	case AutoCRLState(snap, ca) != AutoCRLOn:
		return ConnCAKey
	}
	cc, err := pki.ParseCertificate(ca.DER)
	if err != nil || now.After(cc.NotAfter) || now.Before(cc.NotBefore) {
		return ConnCAExpired
	}
	if CARevocation(snap, caID) != nil {
		return ConnCARevoked
	}
	if ca.Blocked {
		return ConnCABlocked
	}
	return ""
}

// CARevocation returns the revocation of a CA or of one above it, nil when
// none is revoked.
func CARevocation(snap *db.Snapshot, caID int64) *db.Revocation {
	ca := findCert(snap, caID)
	if ca == nil {
		return nil
	}
	for _, c := range chain(snap, ca) {
		if r := revocationOf(snap, c); r != nil {
			return r
		}
	}
	return nil
}

// RevocationOf returns the revocation of a certificate, nil when it is not
// revoked.
func RevocationOf(snap *db.Snapshot, c *db.Cert) *db.Revocation { return revocationOf(snap, c) }

// ConnectorCAs lists the CAs a connector can use: live, valid CA
// certificates that are not revoked and whose key the database keyring opens.
func ConnectorCAs(snap *db.Snapshot, now time.Time) []*db.Cert {
	var out []*db.Cert
	for _, c := range snap.Certs {
		if c.CA && CAProblem(snap, c.ID, now) == "" {
			out = append(out, c)
		}
	}
	return out
}

// CAChain returns the DER certificate of a CA followed by its issuers in
// the database.
func CAChain(snap *db.Snapshot, caID int64) [][]byte {
	var out [][]byte
	if ca := findCert(snap, caID); ca != nil {
		for _, c := range chain(snap, ca) {
			out = append(out, c.DER)
		}
	}
	return out
}

// IssuedBy returns the live certificates a connector issued.
func IssuedBy(snap *db.Snapshot, connectorID int64) []*db.Cert {
	var out []*db.Cert
	for _, c := range snap.Certs {
		if c.ConnectorID == connectorID {
			out = append(out, c)
		}
	}
	return out
}

// MaxProfiles is how many profiles an ACME connector can have.
const MaxProfiles = 20

// maxLifetime is the largest number of units of a profile's lifetime.
const maxLifetime = 100_000

// The share of a lifetime after which clients can be asked to renew.
const (
	MinRenewPercent = 10
	MaxRenewPercent = 90
)

var profileNameRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// ProfileError is why the profile at Index of an ACME connector cannot be
// used.
type ProfileError struct {
	Index  int
	Reason string
}

func (e *ProfileError) Error() string { return e.Reason }

// CheckProfiles reports what is wrong with the profiles of an ACME
// connector, apart from their CAs.
func CheckProfiles(l []db.ACMEProfile) (out []*ProfileError) {
	add := func(i int, format string, a ...any) { out = append(out, &ProfileError{i, fmt.Sprintf(format, a...)}) }
	if len(l) == 0 || len(l) > MaxProfiles {
		add(0, "an ACME connector needs 1 to %d profiles", MaxProfiles)
	}
	seen, defaults := map[string]bool{}, 0
	for i, p := range l {
		key := strings.ToLower(p.Name)
		switch {
		case p.Name == "":
			add(i, "a profile needs a name")
		case !profileNameRE.MatchString(p.Name):
			add(i, "the profile name %q may only have letters, digits, dots, dashes and underscores, 64 at most", p.Name)
		case seen[key]:
			add(i, "more than one profile is named %q", p.Name)
		}
		seen[key] = true
		if p.Default {
			defaults++
		}
		if v := p.Validity; v.N < 1 || v.N > maxLifetime || v.Unit < tmpl.Days || v.Unit > tmpl.Hours || v.Midnight || v.NoExpiry {
			add(i, "the lifetime of the profile %q must be between 1 and %d", p.Name, maxLifetime)
		}
	}
	for i, p := range l {
		if p.RenewPercent != 0 && (p.RenewPercent < MinRenewPercent || p.RenewPercent > MaxRenewPercent) {
			add(i, "clients of the profile %q can renew after %d to %d percent of the lifetime", p.Name, MinRenewPercent, MaxRenewPercent)
		}
	}
	if len(l) > 0 && defaults != 1 {
		add(0, "exactly one profile must be the default")
	}
	return out
}

// SaveConnector creates (ID 0) or updates a connector. action names the
// audit entry; "" means connector.create or connector.update.
func (h *Handle) SaveConnector(ctx context.Context, c *db.Connector, action string) error {
	if !ValidConnectorLabel(c.Label) {
		return errors.New("invalid connector label")
	}
	if c.Name == "" {
		return errors.New("the name must not be empty")
	}
	if c.Type == db.ConnectorACME {
		if l := CheckProfiles(c.Profiles); len(l) > 0 {
			return l[0]
		}
		c.CAID = 0 // the profiles have theirs
	}
	if action == "" {
		action = "connector.update"
		if c.ID == 0 {
			action = "connector.create"
		}
	}
	var old *db.Connector
	if c.ID != 0 && c.Type == db.ConnectorACME {
		snap, err := h.Snapshot(ctx)
		if err != nil {
			return err
		}
		old = snap.Connector(c.ID)
	}
	err := h.DB.Write(ctx, func(tx *db.Tx) error {
		var err error
		if c.ID == 0 {
			err = tx.InsertConnector(ctx, c)
		} else {
			err = tx.UpdateConnector(ctx, c)
		}
		if err == nil && old != nil {
			err = markRenewals(ctx, tx, old, c)
		}
		if err != nil {
			return err
		}
		return tx.Audit(ctx, action, 0, c.Type+" "+c.Label)
	})
	h.changed(ctx)
	return err
}

// DeleteConnector removes a connector; the certificates it issued stay.
func (h *Handle) DeleteConnector(ctx context.Context, id int64) error {
	snap, err := h.Snapshot(ctx)
	if err != nil {
		return err
	}
	c := snap.Connector(id)
	if c == nil {
		return errors.New("the connector does not exist")
	}
	err = h.DB.Write(ctx, func(tx *db.Tx) error {
		if err := tx.DeleteConnector(ctx, id); err != nil {
			return err
		}
		return tx.Audit(ctx, "connector.delete", 0, c.Type+" "+c.Label)
	})
	h.changed(ctx)
	return err
}
