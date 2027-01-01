package store

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/vault"
)

// Errors of the ACME operations.
var (
	// ErrACMEState: the object is not (any more) in a state that allows the
	// change.
	ErrACMEState = errors.New("the state of the ACME object does not allow this")
	// ErrEABUsed: the external account binding key registers no more
	// accounts.
	ErrEABUsed = errors.New("the external account binding key has been used")
	// ErrACMEReplaced: another order replaces the certificate already.
	ErrACMEReplaced = errors.New("the certificate is replaced by another order")
	// ErrACMEOrders: the account has too many open orders.
	ErrACMEOrders = errors.New("the account has too many open orders")
)

// ACME error types (RFC 8555, 6.7) recorded with orders.
const (
	ACMEErrPrefix       = "urn:ietf:params:acme:error:"
	acmeErrUnauthorized = ACMEErrPrefix + "unauthorized"
)

// acmeText identifies an ACME object in the audit log.
func acmeText(connector *db.Connector, what, uuid string) string {
	return fmt.Sprintf("connector %s, %s %s", connector.Label, what, uuid)
}

// eabAAD binds a sealed MAC key to the key ID it belongs to.
func eabAAD(uuid string) []byte { return []byte("acme-eab:" + uuid) }

// CreateEABKey makes an external account binding key for a connector and
// returns it with its MAC key, which cannot be read again.
func (h *Handle) CreateEABKey(ctx context.Context, c *db.Connector, name string, o db.EABOptions, kr *vault.Keyring) (*db.ACMEEABKey, []byte, error) {
	if name == "" {
		return nil, nil, errors.New("the name must not be empty")
	}
	u, err := db.NewUUID()
	if err != nil {
		return nil, nil, err
	}
	secret := make([]byte, 32)
	rand.Read(secret)
	k := &db.ACMEEABKey{UUID: u, ConnectorID: c.ID, Name: name, EABOptions: o}
	if k.Secret, err = kr.Seal(secret, eabAAD(u)); err != nil {
		return nil, nil, err
	}
	err = h.DB.Write(ctx, func(tx *db.Tx) error {
		if err := tx.ACME().InsertEABKey(ctx, k); err != nil {
			return err
		}
		return tx.Audit(ctx, "acme.eab_create", 0, acmeText(c, "key", u)+" ("+name+")"+eabText(o))
	})
	if err != nil {
		return nil, nil, err
	}
	return k, secret, nil
}

// eabText describes the limits of a binding key in the audit log.
func eabText(o db.EABOptions) string {
	s := ", accounts: unlimited"
	if o.MaxAccounts > 0 {
		s = fmt.Sprintf(", accounts: %d", o.MaxAccounts)
	}
	if !o.Expires.IsZero() {
		s += ", expires " + o.Expires.UTC().Format(time.RFC3339)
	}
	if len(o.Names) > 0 {
		s += ", names: " + strings.Join(o.Names, " ")
	}
	if len(o.Profiles) > 0 {
		s += ", profiles: " + strings.Join(o.Profiles, " ")
	}
	return s
}

// ChangeEABKey gives a binding key another name and other limits; those of
// names and profiles count from the next order of its accounts.
func (h *Handle) ChangeEABKey(ctx context.Context, c *db.Connector, k *db.ACMEEABKey, name string, o db.EABOptions) error {
	if name == "" {
		return errors.New("the name must not be empty")
	}
	return h.acmeChange(ctx, "acme.eab_change", acmeText(c, "key", k.UUID)+" ("+name+")"+eabText(o), func(tx *db.Tx) (bool, error) {
		return tx.ACME().SetEABOptions(ctx, k.ID, name, o, time.Now())
	})
}

// RevokeEABKey ends a binding key for good, with its accounts: they are
// disabled, cannot be enabled again, and their open orders end. With certs
// their valid certificates are revoked in the same transaction. It returns how
// many accounts it disabled and how many certificates it revoked.
func (h *Handle) RevokeEABKey(ctx context.Context, c *db.Connector, k *db.ACMEEABKey, certs bool) (disabled, revoked int, err error) {
	snap, err := h.Snapshot(ctx)
	if err != nil {
		return 0, 0, err
	}
	err = h.DB.Write(ctx, func(tx *db.Tx) error {
		now := time.Now()
		ok, err := tx.ACME().RevokeEABKey(ctx, k.ID, now)
		if err != nil {
			return err
		}
		if !ok {
			return ErrACMEState
		}
		l, err := tx.ACME().AccountsOfKey(ctx, k.ID)
		if err != nil {
			return err
		}
		for _, a := range l {
			ok, err := tx.ACME().SetAccountStatus(ctx, a.ID, db.ACMEValid, db.ACMEDisabled)
			if err != nil {
				return err
			}
			if ok {
				disabled++
				if _, err := tx.ACME().CloseAccountOrders(ctx, a.ID, &db.ACMEProblem{Type: acmeErrUnauthorized, Status: 403,
					Detail: "the binding key of the account was revoked"}, now); err != nil {
					return err
				}
			}
			if certs {
				n, err := h.revokeACMECerts(ctx, tx, snap, c, a)
				if err != nil {
					return err
				}
				revoked += n
			}
		}
		return tx.Audit(ctx, "acme.eab_revoke", 0, fmt.Sprintf("%s (%s), accounts disabled: %d, certificates revoked: %d",
			acmeText(c, "key", k.UUID), k.Name, disabled, revoked))
	})
	if err != nil {
		return 0, 0, err
	}
	h.changed(ctx)
	return disabled, revoked, nil
}

// revokeACMECerts revokes the valid certificates of an account.
func (h *Handle) revokeACMECerts(ctx context.Context, tx *db.Tx, snap *db.Snapshot, c *db.Connector, a *db.ACMEAccount) (revoked int, err error) {
	ids, err := tx.ACME().ValidCerts(ctx, a.ID, time.Now())
	if err != nil {
		return 0, err
	}
	for _, id := range ids {
		crt, ca, err := h.issuerOf(snap, id)
		if err != nil {
			return 0, fmt.Errorf("certificate %d: %w", id, err)
		}
		if revocationOf(snap, crt) != nil {
			continue
		}
		if err := tx.Revoke(ctx, ca.ID, db.RevocationRow{Serial: crt.Serial, Date: time.Now()}); err != nil {
			return 0, err
		}
		if err := tx.Audit(ctx, "cert.revoke", id, fmt.Sprintf("serial %s, reason 0, with %s", crt.Serial,
			acmeText(c, "account", a.UUID))); err != nil {
			return 0, err
		}
		revoked++
	}
	return revoked, nil
}

// OpenEABKey returns the MAC key of a binding key that registers accounts.
func OpenEABKey(k *db.ACMEEABKey, kr *vault.Keyring) ([]byte, error) {
	if k.Secret == nil {
		return nil, ErrEABUsed
	}
	return kr.Open(k.Secret, eabAAD(k.UUID))
}

// DeleteEABKey removes an external account binding key without accounts;
// ErrACMEState when it has some.
func (h *Handle) DeleteEABKey(ctx context.Context, c *db.Connector, k *db.ACMEEABKey) error {
	return h.acmeChange(ctx, "acme.eab_delete", acmeText(c, "key", k.UUID)+" ("+k.Name+")", func(tx *db.Tx) (bool, error) {
		return tx.ACME().DeleteEABKey(ctx, k.ID)
	})
}

// resealEAB seals the secrets of the binding keys with a new data key.
func resealEAB(ctx context.Context, tx *db.Tx, old, nk *vault.Keyring) error {
	keys, err := tx.ACME().SealedEABKeys(ctx)
	if err != nil {
		return err
	}
	for _, k := range keys {
		secret, err := OpenEABKey(k, old)
		if err != nil {
			return fmt.Errorf("ACME binding key %s: %w", k.UUID, err)
		}
		blob, err := nk.Seal(secret, eabAAD(k.UUID))
		clear(secret)
		if err != nil {
			return err
		}
		if err := tx.ACME().SetEABSecret(ctx, k.ID, blob); err != nil {
			return err
		}
	}
	return nil
}

// acmeChange runs a guarded change with its audit entry in one
// transaction; ErrACMEState when the change did not apply.
func (h *Handle) acmeChange(ctx context.Context, action, detail string, fn func(tx *db.Tx) (bool, error)) error {
	return h.DB.Write(ctx, func(tx *db.Tx) error {
		ok, err := fn(tx)
		if err != nil {
			return err
		}
		if !ok {
			return ErrACMEState
		}
		if action == "" {
			return nil
		}
		return tx.Audit(ctx, action, 0, detail)
	})
}

// CreateACMEAccount registers an account; with EABKeyID set it uses up
// that key (ErrEABUsed when that happened before). When the connector has
// an account with the same key, that one is returned and nothing changes,
// except that an account without an external account binding gets the new
// one.
func (h *Handle) CreateACMEAccount(ctx context.Context, c *db.Connector, a *db.ACMEAccount) (account *db.ACMEAccount, created bool, err error) {
	err = h.DB.Write(ctx, func(tx *db.Tx) error {
		t := tx.ACME()
		old, err := t.AccountByKey(ctx, c.ID, a.Thumbprint)
		if err != nil {
			return err
		}
		if old != nil && (a.EABKeyID == 0 || old.Binding != "" || old.Status != db.ACMEValid) {
			account = old
			return nil
		}
		if a.EABKeyID != 0 {
			ok, err := t.UseEABKey(ctx, a.EABKeyID, time.Now())
			if err != nil {
				return err
			}
			if !ok {
				return ErrEABUsed
			}
		}
		if old != nil {
			if _, err := t.BindAccount(ctx, old.ID, a.EABKeyID, a.Binding); err != nil {
				return err
			}
			if account, err = t.Account(ctx, c.ID, old.UUID); err != nil {
				return err
			}
			return tx.Audit(ctx, "acme.account_bind", 0, acmeText(c, "account", old.UUID))
		}
		a.ConnectorID = c.ID
		if err := t.InsertAccount(ctx, a); err != nil {
			return err
		}
		account, created = a, true
		return tx.Audit(ctx, "acme.account_create", 0, acmeText(c, "account", a.UUID))
	})
	if err != nil {
		return nil, false, err
	}
	return account, created, nil
}

// SetACMEContacts replaces an account's contacts.
func (h *Handle) SetACMEContacts(ctx context.Context, a *db.ACMEAccount, contacts []string) error {
	return h.acmeChange(ctx, "", "", func(tx *db.Tx) (bool, error) {
		return tx.ACME().SetAccountContacts(ctx, a.ID, contacts)
	})
}

// AcceptACMETerms records that an account agreed to the terms of service.
func (h *Handle) AcceptACMETerms(ctx context.Context, a *db.ACMEAccount) error {
	return h.acmeChange(ctx, "", "", func(tx *db.Tx) (bool, error) { return tx.ACME().SetAccountTerms(ctx, a.ID) })
}

// ChangeACMEKey gives an account a new key; db.ErrACMEKeyInUse when
// another account of the connector has it.
func (h *Handle) ChangeACMEKey(ctx context.Context, c *db.Connector, a *db.ACMEAccount, jwk, thumbprint string) error {
	return h.acmeChange(ctx, "acme.account_key", acmeText(c, "account", a.UUID), func(tx *db.Tx) (bool, error) {
		return tx.ACME().SetAccountKey(ctx, a.ID, a.Thumbprint, jwk, thumbprint)
	})
}

// DeactivateACMEAccount ends an account at the client's request, for good.
func (h *Handle) DeactivateACMEAccount(ctx context.Context, c *db.Connector, a *db.ACMEAccount) error {
	return h.acmeChange(ctx, "acme.account_deactivate", acmeText(c, "account", a.UUID), func(tx *db.Tx) (bool, error) {
		ok, err := tx.ACME().SetAccountStatus(ctx, a.ID, db.ACMEValid, db.ACMEDeactivated)
		if !ok || err != nil {
			return ok, err
		}
		_, err = tx.ACME().CloseAccountOrders(ctx, a.ID, &db.ACMEProblem{Type: acmeErrUnauthorized, Status: 403,
			Detail: "the account was deactivated"}, time.Now())
		return true, err
	})
}

// DisableACMEAccount locks an account out until EnableACMEAccount; its
// open orders end.
func (h *Handle) DisableACMEAccount(ctx context.Context, c *db.Connector, a *db.ACMEAccount) error {
	return h.acmeChange(ctx, "acme.account_disable", acmeText(c, "account", a.UUID), func(tx *db.Tx) (bool, error) {
		ok, err := tx.ACME().SetAccountStatus(ctx, a.ID, db.ACMEValid, db.ACMEDisabled)
		if !ok || err != nil {
			return ok, err
		}
		_, err = tx.ACME().CloseAccountOrders(ctx, a.ID, &db.ACMEProblem{Type: acmeErrUnauthorized, Status: 403,
			Detail: "the account was disabled"}, time.Now())
		return true, err
	})
}

// EnableACMEAccount lets a disabled account work again.
func (h *Handle) EnableACMEAccount(ctx context.Context, c *db.Connector, a *db.ACMEAccount) error {
	return h.acmeChange(ctx, "acme.account_enable", acmeText(c, "account", a.UUID), func(tx *db.Tx) (bool, error) {
		return tx.ACME().SetAccountStatus(ctx, a.ID, db.ACMEDisabled, db.ACMEValid)
	})
}

// DeleteACMEAccount removes an account with its orders. Its certificates
// stay; with revoke, those still valid are revoked in the same
// transaction. It returns how many were revoked.
func (h *Handle) DeleteACMEAccount(ctx context.Context, c *db.Connector, a *db.ACMEAccount, revoke bool) (revoked int, err error) {
	snap, err := h.Snapshot(ctx)
	if err != nil {
		return 0, err
	}
	err = h.acmeChange(ctx, "acme.account_delete", acmeText(c, "account", a.UUID), func(tx *db.Tx) (bool, error) {
		if revoke {
			if revoked, err = h.revokeACMECerts(ctx, tx, snap, c, a); err != nil {
				return false, err
			}
		}
		return tx.ACME().DeleteAccount(ctx, a.ID)
	})
	if err != nil {
		return 0, err
	}
	if revoked > 0 {
		h.changed(ctx)
	}
	return revoked, nil
}

// CreateACMEOrder stores a new order of an account that may have at most
// maxOpen open ones (0: any number). It fails with ErrACMEState when a
// proof the order uses is not valid any more, and with ErrACMEReplaced when
// another order replaces the same certificate.
func (h *Handle) CreateACMEOrder(ctx context.Context, o *db.ACMEOrder, maxOpen int) error {
	return h.DB.Write(ctx, func(tx *db.Tx) error {
		if err := acmeRoom(ctx, tx, o.AccountID, maxOpen); err != nil {
			return err
		}
		if o.Replaces != "" {
			if by, err := tx.ACME().ReplacedBy(ctx, o.ConnectorID, o.Replaces, time.Now()); err != nil {
				return err
			} else if by != nil {
				return ErrACMEReplaced
			}
		}
		ok, err := tx.ACME().InsertOrder(ctx, o)
		if err == nil && !ok {
			err = ErrACMEState
		}
		return err
	})
}

// RequestACMERenewal asks clients to renew certificates early: all of the
// connector's, those whose clients get the profile p, or that of an order,
// unless they are nil. It returns how many there are.
func (h *Handle) RequestACMERenewal(ctx context.Context, c *db.Connector, p *db.ACMEProfile, o *db.ACMEOrder) (n int, err error) {
	what, id := "connector "+c.Label, int64(0)
	if p != nil {
		what += ", profile " + p.Name
	}
	if o != nil {
		what, id = acmeText(c, "order", o.UUID)+": "+ACMENames(o.Names), o.ID
	}
	err = h.DB.Write(ctx, func(tx *db.Tx) error {
		if n, err = tx.ACME().RequestRenewal(ctx, c.ID, p, id, time.Now()); err != nil {
			return err
		}
		return tx.Audit(ctx, "acme.renew", 0, fmt.Sprintf("%s, %d certificate(s)", what, n))
	})
	return n, err
}

// markRenewals records which certificates of a connector should be renewed
// early because its profiles change from those of old to those of c, and
// takes that back where it no longer holds. What the administrator asked for
// stays.
func markRenewals(ctx context.Context, tx *db.Tx, old, c *db.Connector) error {
	now := time.Now()
	l, err := tx.ACME().IssuedOrders(ctx, c.ID, now)
	if err != nil {
		return err
	}
	for _, o := range l {
		if o.RenewReason == db.RenewManual {
			continue
		}
		was, is := old.ProfileOf(o.Profile, o.Asked), c.ProfileOf(o.Profile, o.Asked)
		reason := ""
		if is == nil {
			if reason = o.RenewReason; was != nil {
				reason = db.RenewRemoved
			}
		} else {
			// Outlives what is issued now.
			_, end := is.Validity.Span(now)
			longer := o.NotAfter.After(end)
			switch {
			case is.CAID != o.IssuerID && (was == nil || is.CAID != was.CAID || o.RenewReason == db.RenewCA):
				reason = db.RenewCA
			case longer && (was == nil || is.Validity != was.Validity || o.RenewReason == db.RenewLifetime):
				reason = db.RenewLifetime
			}
		}
		switch {
		case reason == o.RenewReason:
			continue
		case reason == "":
			err = tx.ACME().SetRenewal(ctx, o.ID, time.Time{}, "")
		default:
			err = tx.ACME().SetRenewal(ctx, o.ID, now, reason)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// acmeRoom fails with ErrACMEOrders when an account has maxOpen open orders
// and authorizations (0: any number).
func acmeRoom(ctx context.Context, tx *db.Tx, account int64, maxOpen int) error {
	if maxOpen <= 0 {
		return nil
	}
	n, err := tx.ACME().OpenOrders(ctx, account)
	if err == nil && n >= maxOpen {
		err = ErrACMEOrders
	}
	return err
}

// CreateACMEAuthorization stores a name an account wants to prove in
// advance; it counts as one of its open orders.
func (h *Handle) CreateACMEAuthorization(ctx context.Context, z *db.ACMEAuthorization, maxOpen int) error {
	return h.DB.Write(ctx, func(tx *db.Tx) error {
		if err := acmeRoom(ctx, tx, z.AccountID, maxOpen); err != nil {
			return err
		}
		return tx.ACME().InsertAuthorization(ctx, z)
	})
}

// StartACMEChallenge queues a challenge for its check, or begins its next
// round of tries at once. It reports false when there is nothing to start.
func (h *Handle) StartACMEChallenge(ctx context.Context, id int64) (started bool, err error) {
	err = h.DB.Write(ctx, func(tx *db.Tx) error {
		started, err = tx.ACME().StartChallenge(ctx, id, time.Now())
		return err
	})
	return started, err
}

// SetACMEPersist records what a client uses to answer an open dns-persist-01
// challenge; false when it chose another domain's record before.
func (h *Handle) SetACMEPersist(ctx context.Context, id int64, accountURL, ancestor string) (ok bool, err error) {
	err = h.DB.Write(ctx, func(tx *db.Tx) error {
		ok, err = tx.ACME().SetPersist(ctx, id, accountURL, ancestor)
		return err
	})
	return ok, err
}

// RecordACMECAA stores a check of the CAA records of an order's names.
func (h *Handle) RecordACMECAA(ctx context.Context, o *db.ACMEOrder, t db.ACMETry) error {
	return h.DB.Write(ctx, func(tx *db.Tx) error { return tx.ACME().SetCAA(ctx, o.ID, t) })
}

// RecordACMETry stores the outcome of a check of the challenge ch, which
// proves the authorization z: a valid challenge makes it valid until
// z.Expires, no later than which its order ends, and that ready once all
// are. An outcome that comes too
// late (the order was closed or accepted meanwhile) is dropped.
func (h *Handle) RecordACMETry(ctx context.Context, z *db.ACMEAuthorization, ch *db.ACMEChallenge) error {
	return h.DB.Write(ctx, func(tx *db.Tx) error {
		t := tx.ACME()
		if ok, err := t.RecordTry(ctx, ch); err != nil || !ok || ch.Status != db.ACMEValid {
			return err
		}
		ok, err := t.ValidateAuthorization(ctx, z.ID, ch.Type, z.Expires, time.Now())
		if err != nil || !ok || z.Advance() {
			return err
		}
		if err := t.ShortenOrder(ctx, z.OrderID, z.Expires); err != nil {
			return err
		}
		_, err = t.ReadyOrder(ctx, z.OrderID)
		return err
	})
}

// DeactivateACMEAuthorization ends an authorization at the client's
// request; open orders that need it end too.
func (h *Handle) DeactivateACMEAuthorization(ctx context.Context, z *db.ACMEAuthorization) error {
	return h.deactivateACMEAuthorization(ctx, "", "", z)
}

// RevokeACMEProof is DeactivateACMEAuthorization by the administrator.
func (h *Handle) RevokeACMEProof(ctx context.Context, c *db.Connector, a *db.ACMEAccount, z *db.ACMEAuthorization) error {
	return h.deactivateACMEAuthorization(ctx, "acme.authorization_deactivate", acmeText(c, "account", a.UUID)+": "+z.Name.Value, z)
}

func (h *Handle) deactivateACMEAuthorization(ctx context.Context, action, detail string, z *db.ACMEAuthorization) error {
	return h.acmeChange(ctx, action, detail, func(tx *db.Tx) (bool, error) {
		ok, err := tx.ACME().DeactivateAuthorization(ctx, z.ID)
		if !ok || err != nil {
			return ok, err
		}
		_, err = tx.ACME().CloseProofOrders(ctx, z, &db.ACMEProblem{Type: acmeErrUnauthorized, Status: 403,
			Detail: "the authorization for " + z.Name.Value + " was deactivated"}, time.Now())
		return true, err
	})
}

// AcceptACMEOrder makes a pending order ready without its challenges: its
// open authorizations are marked as accepted by hand.
func (h *Handle) AcceptACMEOrder(ctx context.Context, c *db.Connector, o *db.ACMEOrder) error {
	return h.acmeChange(ctx, "acme.order_accept", acmeText(c, "order", o.UUID)+": "+ACMENames(o.Names), func(tx *db.Tx) (bool, error) {
		cur, err := tx.ACME().OrderByID(ctx, o.ID)
		if err != nil || cur == nil || cur.Status != db.ACMEPending || !cur.Expires.After(time.Now()) {
			return false, err
		}
		if err := tx.ACME().AcceptAuthorizations(ctx, o.ID, time.Now()); err != nil {
			return false, err
		}
		return tx.ACME().ReadyOrder(ctx, o.ID)
	})
}

// RejectACMEOrder makes an open order invalid.
func (h *Handle) RejectACMEOrder(ctx context.Context, c *db.Connector, o *db.ACMEOrder) error {
	return h.acmeChange(ctx, "acme.order_reject", acmeText(c, "order", o.UUID)+": "+ACMENames(o.Names), func(tx *db.Tx) (bool, error) {
		return tx.ACME().CloseOrder(ctx, o.ID, &db.ACMEProblem{Type: acmeErrUnauthorized, Status: 403,
			Detail: "the order was rejected by the administrator"}, time.Now())
	})
}

// DeleteACMEOrder removes an order; its certificate stays.
func (h *Handle) DeleteACMEOrder(ctx context.Context, c *db.Connector, o *db.ACMEOrder) error {
	return h.acmeChange(ctx, "acme.order_delete", acmeText(c, "order", o.UUID)+": "+ACMENames(o.Names), func(tx *db.Tx) (bool, error) {
		return tx.ACME().DeleteOrder(ctx, o.ID)
	})
}

// ACMENames lists the names of an order in one line.
func ACMENames(names []db.ACMEName) string {
	var s []byte
	for i, n := range names {
		if i > 0 {
			s = append(s, ", "...)
		}
		s = append(s, n.Value...)
	}
	return string(s)
}

// FinishACMEOrder is the CSRIssue hook that makes the ready order o valid
// with the certificate just issued. When the order is not ready any more
// (a parallel request was faster, it expired, the account was disabled)
// it fails with ErrACMEState and nothing is issued.
func FinishACMEOrder(o *db.ACMEOrder) func(context.Context, *db.Tx, int64, string) error {
	return func(ctx context.Context, tx *db.Tx, certID int64, serial string) error {
		ok, err := tx.ACME().FinishOrder(ctx, o.ID, certID, serial, time.Now())
		if err == nil && !ok {
			err = ErrACMEState
		}
		return err
	}
}

// ExpireACMEOrders ends the open orders, and the names yet to be proven in
// advance, whose time is up.
func (h *Handle) ExpireACMEOrders(ctx context.Context) (n int, err error) {
	// Mostly there are none: do not start a write transaction for that.
	if n, err = h.DB.ACME().ExpiredOrders(ctx, time.Now()); err != nil || n == 0 {
		return 0, err
	}
	err = h.DB.Write(ctx, func(tx *db.Tx) error {
		n, err = tx.ACME().ExpireOrders(ctx, &db.ACMEProblem{Type: acmeErrUnauthorized, Status: 403,
			Detail: "the order expired before it was completed"}, time.Now())
		if err != nil {
			return err
		}
		z, err := tx.ACME().ExpireAuthorizations(ctx, time.Now())
		n += z
		return err
	})
	return n, err
}

// A cleanup moves at most cleanBatch certificates to the trash at a time,
// so that a long backlog does not block the database, and cleanBatches
// times that in one run. Tests lower them.
var (
	cleanBatch   = 200
	cleanBatches = 25
)

// CleanACME deletes a connector's orders that finished, and names proven in
// advance that expired, more than orderDays ago and moves the certificates
// it issued to the trash that expired more than certDays ago; 0 leaves
// either alone. With an error it returns what was done before it.
func (h *Handle) CleanACME(ctx context.Context, c *db.Connector, orderDays, certDays int) (orders, certs int, err error) {
	now := time.Now()
	if orderDays > 0 {
		var n int
		err := h.DB.Write(ctx, func(tx *db.Tx) error {
			before := now.AddDate(0, 0, -orderDays)
			done, err := tx.ACME().DeleteOldOrders(ctx, c.ID, before, now)
			if err != nil {
				return err
			}
			// After the orders: they keep the proofs they used.
			proofs, err := tx.ACME().DeleteOldAuthorizations(ctx, c.ID, before)
			n = done + proofs
			return err
		})
		if err != nil {
			return 0, 0, err
		}
		orders = n
	}
	if certDays <= 0 {
		return orders, 0, nil
	}
	defer func() {
		if certs > 0 {
			h.changed(ctx)
		}
	}()
	for range cleanBatches {
		n, err := h.trashExpired(ctx, c, now.AddDate(0, 0, -certDays))
		if err != nil {
			return orders, certs, err
		}
		certs += n
		if n < cleanBatch {
			break
		}
	}
	return orders, certs, nil
}

// trashExpired moves up to cleanBatch certificates of a connector that
// expired before the given time to the trash. The caller reloads.
func (h *Handle) trashExpired(ctx context.Context, c *db.Connector, before time.Time) (int, error) {
	var ids []int64
	err := h.DB.Write(ctx, func(tx *db.Tx) (err error) {
		if ids, err = tx.ACME().ExpiredCerts(ctx, c.ID, before, cleanBatch); err != nil {
			return err
		}
		for _, id := range ids {
			if err := tx.Audit(ctx, "item.trash", id, "expired, connector "+c.Label); err != nil {
				return err
			}
			if err := tx.Trash(ctx, id); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return len(ids), nil
}
