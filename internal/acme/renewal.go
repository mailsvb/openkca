package acme

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"math/big"
	"strings"
	"time"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/store"
)

// Renewal information (ARI, RFC 9773): when a client should renew a
// certificate.

// Why a certificate should be renewed early, besides the reasons recorded
// with its order (db.RenewRemoved and so on).
const (
	RenewRevoked   = "revoked"    // it is revoked
	RenewCARevoked = "ca_revoked" // its CA or one above that is
)

const (
	// earlySpread is over which time clients are spread that renew early for
	// the same reason.
	earlySpread = 24 * time.Hour
	// maxSpread limits the window of a normal renewal, a fiftieth of the
	// lifetime.
	maxSpread = 48 * time.Hour
	minSpread = time.Minute
	// shortLived is the lifetime below which half of it passes before the
	// renewal, not two thirds.
	shortLived = 10 * 24 * time.Hour
	// maxPoll is how long clients wait before they ask again.
	maxPoll = 6 * time.Hour
)

// Renewal is the window a client should renew a certificate in.
type Renewal struct {
	Start, End time.Time
	Reason     string // "" at the normal time
	// Poll is how long to wait before asking again.
	Poll time.Duration
}

// RenewalOf tells when the certificate crt of the connector c should be
// renewed. o is its order, nil when that was deleted.
func RenewalOf(snap *db.Snapshot, c *db.Connector, crt *db.Cert, o *db.ACMEOrder, now time.Time) Renewal {
	// From the issuance: the validity starts before that.
	issued := crt.NotBefore
	if o != nil && !o.Finished.IsZero() {
		issued = o.Finished
	}
	left := max(crt.NotAfter.Sub(issued), minSpread)
	r := Renewal{Poll: min(maxPoll, max(minSpread, left/24)).Truncate(time.Second)}
	if v := store.RevocationOf(snap, crt); v != nil {
		// All of it in the past, also for clocks that are behind.
		r.Start, r.End, r.Reason = v.Date.Add(-2*earlySpread), v.Date.Add(-earlySpread), RenewRevoked
		return r
	}
	var p *db.ACMEProfile
	if o != nil {
		p = c.ProfileOf(o.Profile, o.Asked)
	}
	if p == nil {
		p = c.DefaultProfile()
	}
	after := left * 2 / 3
	if left < shortLived {
		after = left / 2
	}
	if p != nil && p.RenewPercent > 0 {
		after = left * time.Duration(p.RenewPercent) / 100
	}
	r.Start = issued.Add(after)
	r.End = r.Start.Add(min(maxSpread, max(minSpread, left/50)))

	// Early, but only if the client can get another one now.
	if p == nil || store.CAProblem(snap, p.CAID, now) != "" {
		return r
	}
	var from time.Time
	reason := ""
	if o != nil && !o.RenewFrom.IsZero() {
		from, reason = o.RenewFrom, o.RenewReason
	}
	if v := store.CARevocation(snap, crt.IssuerID); v != nil {
		if reason = RenewCARevoked; from.IsZero() || v.Date.Before(from) {
			from = v.Date
		}
	}
	if from.IsZero() || !from.Before(r.Start) {
		return r
	}
	r.Start, r.Reason = from, reason
	r.End = from.Add(max(minSpread, min(earlySpread, crt.NotAfter.Sub(from)/2)))
	return r
}

// CertID is a certificate's ID in renewal information (RFC 9773, 4.1): its
// authority key identifier and serial number; "" when it has no such
// identifier.
func CertID(der []byte) string {
	x, err := pki.ParseCertificate(der)
	if err != nil || len(x.AuthorityKeyId) == 0 {
		return ""
	}
	serial, err := asn1.Marshal(x.SerialNumber)
	if err != nil {
		return ""
	}
	var v asn1.RawValue
	if _, err := asn1.Unmarshal(serial, &v); err != nil {
		return ""
	}
	return b64.EncodeToString(x.AuthorityKeyId) + "." + b64.EncodeToString(v.Bytes)
}

// FindCert returns the certificate a connector issued that has the ID, nil
// without one. The error says that it is no ID.
func FindCert(snap *db.Snapshot, connectorID int64, id string) (*db.Cert, error) {
	keyID, serial, ok := strings.Cut(id, ".")
	aki, err := b64.DecodeString(keyID)
	number, err2 := b64.DecodeString(serial)
	if !ok || errors.Join(err, err2) != nil || len(aki) == 0 || len(number) == 0 || len(number) > 32 {
		return nil, errors.New("the certificate ID is malformed")
	}
	hex := db.SerialHex(new(big.Int).SetBytes(number))
	for _, c := range snap.Certs {
		if c.ConnectorID != connectorID || c.Serial != hex {
			continue
		}
		if x, err := pki.ParseCertificate(c.DER); err == nil && bytes.Equal(x.AuthorityKeyId, aki) && CertID(c.DER) == id {
			return c, nil
		}
	}
	return nil, nil
}
