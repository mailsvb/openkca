package acmeserver

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/mailsvb/openkca/internal/acme"
	"github.com/mailsvb/openkca/internal/auth"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/store"
)

const maxContacts = 10

func seconds(d time.Duration) string { return strconv.Itoa(max(1, int(d/time.Second))) }

// writeAccount answers with an account object (RFC 8555, 7.1.2). An account
// disabled in OpenKCA is "revoked".
func (q *request) writeAccount(status int, a *db.ACMEAccount) error {
	v := map[string]any{"status": a.Status, "contact": a.Contacts, "orders": q.url("acct", a.UUID, "orders")}
	if a.Status == db.ACMEDisabled {
		v["status"] = "revoked"
	}
	if a.Contacts == nil {
		v["contact"] = []string{}
	}
	if a.Terms {
		v["termsOfServiceAgreed"] = true
	}
	if a.Binding != "" {
		v["externalAccountBinding"] = json.RawMessage(a.Binding)
	}
	q.w.Header().Set("Location", q.url("acct", a.UUID))
	return q.reply(status, v)
}

// checkContacts accepts mailto addresses (RFC 8555, 7.3): one address, no
// headers.
func checkContacts(l []string) error {
	if len(l) > maxContacts {
		return fail(http.StatusBadRequest, "invalidContact", "at most %d contacts are allowed", maxContacts)
	}
	for _, c := range l {
		scheme, addr, _ := strings.Cut(c, ":")
		if !strings.EqualFold(scheme, "mailto") {
			return fail(http.StatusBadRequest, "unsupportedContact", "contacts must be mailto addresses")
		}
		plain, err := url.PathUnescape(addr)
		if err == nil {
			var a *mail.Address
			if a, err = mail.ParseAddress(plain); err == nil && (a.Name != "" || a.Address != plain) {
				err = errors.New("not a plain address")
			}
		}
		if err != nil || len(c) > 320 || strings.ContainsAny(addr, "?,") {
			return fail(http.StatusBadRequest, "invalidContact", "%q is not a valid contact", c)
		}
	}
	return nil
}

// newAccount registers an account or finds the one of the key (RFC 8555,
// 7.3).
func (q *request) newAccount(string, string) error {
	var m struct {
		Contact              []string        `json:"contact"`
		TermsOfServiceAgreed bool            `json:"termsOfServiceAgreed"`
		OnlyReturnExisting   bool            `json:"onlyReturnExisting"`
		Binding              json.RawMessage `json:"externalAccountBinding"`
	}
	if ro, err := q.payload(&m); err != nil {
		return err
	} else if ro {
		return malformed("the payload is empty")
	}
	ctx := q.Context()
	old, err := q.acme().AccountByKey(ctx, q.c.ID, q.key.Thumbprint)
	if err != nil {
		return err
	}
	if old != nil && old.Status != db.ACMEValid {
		return accountClosed(old)
	}
	if err := q.keyAllowed(q.key); err != nil {
		return err
	}
	// An account from before the binding was required can still get one.
	bind := q.cfg.EAB && !m.OnlyReturnExisting && (old == nil || old.Binding == "")
	if old != nil && (!bind || m.Binding == nil) {
		return q.writeAccount(http.StatusOK, old)
	}
	if old == nil && m.OnlyReturnExisting {
		return fail(http.StatusBadRequest, "accountDoesNotExist", "there is no account with this key")
	}
	ip := q.h.opt.ClientIP(q.Request)
	a := &db.ACMEAccount{Contacts: m.Contact, JWK: q.key.JSON, Thumbprint: q.key.Thumbprint,
		Terms: m.TermsOfServiceAgreed, Client: ip}
	if old == nil {
		if err := checkContacts(m.Contact); err != nil {
			return err
		}
		if q.cfg.TermsRequired && !m.TermsOfServiceAgreed {
			q.w.Header().Add("Link", `<`+q.h.TermsURL(q.Request, q.cfg)+`>;rel="terms-of-service"`)
			return fail(http.StatusForbidden, "userActionRequired", "the terms of service must be agreed to")
		}
		if q.h.accounts.Blocked(auth.ClientKey(ip)) {
			return rateLimited("too many new accounts, try again later", time.Hour)
		}
	}
	if bind {
		k, err := q.binding(m.Binding)
		if err != nil {
			var p *problem
			if m.Binding != nil && errors.As(err, &p) {
				q.h.badSigs.Fail(auth.ClientKey(ip))
			}
			return err
		}
		a.EABKeyID, a.Binding = k.ID, compact(m.Binding)
	}
	got, created, err := q.store.CreateACMEAccount(ctx, q.c, a)
	switch {
	case errors.Is(err, store.ErrEABUsed):
		return unauthorized("the key of the external account binding registers no more accounts")
	case err != nil:
		return err
	case !created:
		return q.writeAccount(http.StatusOK, got)
	}
	q.h.accounts.Fail(auth.ClientKey(ip))
	q.h.opt.Log.Info("ACME account created", "db", q.bg.Name, "label", q.c.Label, "account", got.UUID, "client", ip)
	return q.writeAccount(http.StatusCreated, got)
}

func compact(b json.RawMessage) string {
	var v any
	json.Unmarshal(b, &v)
	out, _ := json.Marshal(v)
	return string(out)
}

// binding checks an external account binding: signed with the MAC key of
// a binding key of this connector that registers accounts, for this address and the
// account's key (RFC 8555, 7.3.4).
func (q *request) binding(raw json.RawMessage) (*db.ACMEEABKey, error) {
	if raw == nil {
		return nil, externalAccountRequired()
	}
	j, err := acme.ParseJWS(raw)
	if err != nil {
		return nil, malformed("external account binding: %v", err)
	}
	if j.KID == "" || j.Nonce != "" {
		return nil, malformed("the external account binding needs a key ID and must not have a nonce")
	}
	if j.URL != q.jws.URL {
		return nil, malformed("the external account binding is for another address")
	}
	if k, err := acme.ParseJWK(j.Payload); err != nil || k.Thumbprint != q.key.Thumbprint {
		return nil, malformed("the external account binding is not for the account's key")
	}
	k, err := q.acme().EABKey(q.Context(), q.c.ID, j.KID)
	if err != nil {
		return nil, err
	}
	if k != nil && !k.Revoked.IsZero() {
		return nil, unauthorized("the key of the external account binding was revoked")
	}
	// The same answer for unknown, used and wrong keys.
	refused := unauthorized("the external account binding is not valid: unknown or used key ID, or wrong MAC key")
	if k == nil || k.Secret == nil {
		return nil, refused
	}
	kr := q.bg.Keyring()
	if kr == nil {
		return nil, unavailable()
	}
	secret, err := store.OpenEABKey(k, kr)
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	if err := j.VerifyMAC(secret); errors.Is(err, acme.ErrAlgorithm) {
		return nil, malformed("%v", err)
	} else if err != nil {
		return nil, refused
	}
	if k.Expired(q.h.now()) {
		return nil, unauthorized("the key of the external account binding has expired")
	}
	return k, nil
}

// serveAccount reads, changes or deactivates the signer's account, or lists
// its orders.
func (q *request) serveAccount(id, sub string) error {
	if sub == "orders" && id == q.account.UUID {
		return q.accountOrders()
	}
	if sub != "" {
		return notFound()
	}
	if id != q.account.UUID {
		return unauthorized("the request is signed by another account")
	}
	var m struct {
		Contact              *[]string `json:"contact"`
		Status               string    `json:"status"`
		TermsOfServiceAgreed bool      `json:"termsOfServiceAgreed"`
	}
	ro, err := q.payload(&m)
	if err != nil {
		return err
	}
	ctx, a := q.Context(), q.account
	switch {
	case ro:
	case m.Status == db.ACMEDeactivated:
		if err := q.store.DeactivateACMEAccount(ctx, q.c, a); err != nil {
			return stateProblem(err)
		}
		a.Status = db.ACMEDeactivated
	case m.Status != "" && m.Status != a.Status:
		return malformed("the status can only be changed to \"deactivated\"")
	default:
		if m.Contact != nil {
			if err := checkContacts(*m.Contact); err != nil {
				return err
			}
			if err := q.store.SetACMEContacts(ctx, a, *m.Contact); err != nil {
				return stateProblem(err)
			}
			a.Contacts = *m.Contact
		}
		if m.TermsOfServiceAgreed && !a.Terms {
			if err := q.store.AcceptACMETerms(ctx, a); err != nil {
				return stateProblem(err)
			}
			a.Terms = true
		}
	}
	return q.writeAccount(http.StatusOK, a)
}

// stateProblem answers a change that came too late.
func stateProblem(err error) error {
	if errors.Is(err, store.ErrACMEState) {
		return unauthorized("the account or order was changed or closed meanwhile")
	}
	return err
}

// ordersPage is how many orders an account's list has per page.
const ordersPage = 100

// accountOrders lists the account's orders that did not fail (RFC 8555,
// 7.1.2.1).
func (q *request) accountOrders() error {
	before := int64(0)
	if s := q.URL.Query().Get("cursor"); s != "" {
		var err error
		if before, err = strconv.ParseInt(s, 10, 64); err != nil || before <= 0 {
			return malformed("bad cursor")
		}
	}
	l, err := q.acme().Orders(q.Context(), db.ACMEOrderFilter{ConnectorID: q.c.ID, AccountID: q.account.ID, Before: before, Limit: ordersPage})
	if err != nil {
		return err
	}
	urls := []string{}
	for _, o := range l {
		if o.Status != db.ACMEInvalid {
			urls = append(urls, q.url("order", o.UUID))
		}
	}
	if len(l) == ordersPage {
		q.w.Header().Add("Link", `<`+q.url("acct", q.account.UUID, "orders")+"?cursor="+strconv.FormatInt(l[len(l)-1].ID, 10)+`>;rel="next"`)
	}
	return q.reply(http.StatusOK, map[string]any{"orders": urls})
}

// keyChange gives the account a new key (RFC 8555, 7.3.5). The payload is
// itself a request signed with the new key.
func (q *request) keyChange(string, string) error {
	inner, err := acme.ParseJWS(q.jws.Payload)
	if err != nil {
		return malformed("the inner request: %v", err)
	}
	if inner.JWK == nil || inner.URL != q.jws.URL || inner.Nonce != "" {
		return malformed("the inner request must carry the new key and the same address, and no nonce")
	}
	k, err := acme.ParseJWK(inner.JWK)
	if err != nil {
		return signatureProblem(err)
	}
	if err := inner.Verify(k); err != nil {
		if errors.Is(err, acme.ErrSignature) {
			return malformed("the inner request: %v", err)
		}
		return signatureProblem(err)
	}
	var m struct {
		Account string          `json:"account"`
		OldKey  json.RawMessage `json:"oldKey"`
	}
	if err := json.Unmarshal(inner.Payload, &m); err != nil {
		return malformed("the inner request's payload is not the expected JSON object")
	}
	if m.Account != q.jws.KID {
		return malformed("the inner request names another account")
	}
	if old, err := acme.ParseJWK(m.OldKey); err != nil || old.Thumbprint != q.account.Thumbprint {
		return malformed("the inner request names another old key")
	}
	if err := q.keyAllowed(k); err != nil {
		return err
	}
	ctx := q.Context()
	err = q.store.ChangeACMEKey(ctx, q.c, q.account, k.JSON, k.Thumbprint)
	if errors.Is(err, db.ErrACMEKeyInUse) {
		p := fail(http.StatusConflict, "malformed", "an account uses the new key already")
		if other, err := q.acme().AccountByKey(ctx, q.c.ID, k.Thumbprint); err == nil && other != nil {
			p.header = map[string]string{"Location": q.url("acct", other.UUID)}
		}
		return p
	}
	if err != nil {
		return stateProblem(err)
	}
	return q.writeAccount(http.StatusOK, q.account)
}
