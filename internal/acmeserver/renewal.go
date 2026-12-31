package acmeserver

import (
	"net/http"
	"slices"

	"github.com/mailsvb/openkca/internal/acme"
	"github.com/mailsvb/openkca/internal/db"
)

// renewalInfo tells when a certificate should be renewed (RFC 9773, 4).
func (q *request) renewalInfo(id string) error {
	c, err := acme.FindCert(q.snap, q.c.ID, id)
	if err != nil {
		return malformed("%v", err)
	}
	if c == nil {
		return fail(http.StatusNotFound, "malformed", "this server did not issue the certificate")
	}
	o, err := q.acme().OrderByCert(q.Context(), q.c.ID, c.ID)
	if err != nil {
		return err
	}
	r := acme.RenewalOf(q.snap, q.c, c, o, q.h.now())
	q.w.Header().Set("Retry-After", seconds(r.Poll))
	return q.reply(http.StatusOK, map[string]any{"suggestedWindow": map[string]string{"start": stamp(r.Start), "end": stamp(r.End)}})
}

// checkReplaces checks that an order may name the certificate it renews: one
// of the same account with a name in common (RFC 9773, 5). One the server
// does not know, of another CA or deleted since, is ignored: some clients
// would otherwise never get their next certificate.
func (q *request) checkReplaces(o *db.ACMEOrder) error {
	c, err := acme.FindCert(q.snap, q.c.ID, o.Replaces)
	if err != nil {
		return malformed("%v", err)
	}
	if c == nil {
		o.Replaces = ""
		return nil
	}
	old, err := q.acme().OrderByCert(q.Context(), q.c.ID, c.ID)
	if err != nil {
		return err
	}
	if old == nil {
		o.Replaces = ""
		return nil
	}
	if old.AccountID != q.account.ID {
		return unauthorized("the certificate to replace belongs to another account")
	}
	if !slices.ContainsFunc(o.Names, func(n db.ACMEName) bool { return slices.Contains(old.Names, n) }) {
		return malformed("the certificate to replace has none of the order's names")
	}
	return nil
}
