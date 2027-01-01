package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/mailsvb/openkca/internal/tmpl"
)

// States of ACME objects (RFC 8555, 7.1.6). A disabled account is shown to
// clients as revoked.
const (
	ACMEPending     = "pending"
	ACMEProcessing  = "processing"
	ACMEReady       = "ready"
	ACMEValid       = "valid"
	ACMEInvalid     = "invalid"
	ACMEDisabled    = "disabled"
	ACMEDeactivated = "deactivated"
	ACMEExpired     = "expired"
)

// ACMEManual is the method of an authorization accepted by hand.
const ACMEManual = "manual"

// ErrACMEKeyInUse is returned when another account of the connector has the
// key already.
var ErrACMEKeyInUse = errors.New("db: another ACME account uses this key")

// ACMEName is a name an order is for: type "dns" (a host name, for a
// wildcard with "*.") or "ip".
type ACMEName struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// ACMEProblem is why an order or a challenge failed (RFC 7807).
type ACMEProblem struct {
	Type   string `json:"type"`
	Detail string `json:"detail"`
	Status int    `json:"status,omitempty"`
}

// ACMEEABKey is an external account binding key. Its UUID is the key ID the
// client sends.
type ACMEEABKey struct {
	ID          int64
	UUID        string
	ConnectorID int64
	Name        string
	Secret      []byte // sealed MAC key, nil once it registers no more
	Created     time.Time
	EABOptions
	Registered int       // accounts it has registered, deleted ones too
	Accounts   int       // those there are
	LastUsed   time.Time // when it registered the last one, zero = not yet
	Used       time.Time // since when it has no secret any more, zero = it has
	Revoked    time.Time // zero = not
}

// EABOptions are what a binding key may be limited to.
type EABOptions struct {
	Expires     time.Time // it registers no accounts after that, zero = no end
	MaxAccounts int       // 0 = no limit
	Names       []string  // host name patterns and networks its accounts may use, none = the connector's
	Profiles    []string  // names of the profiles they may use, none = all
}

// Expired reports whether the key registers no more accounts at now.
func (k *ACMEEABKey) Expired(now time.Time) bool { return !k.Expires.IsZero() && !k.Expires.After(now) }

// ACMEAccount is an account of an ACME connector.
type ACMEAccount struct {
	ID          int64
	UUID        string
	ConnectorID int64
	Status      string // ACMEValid, ACMEDisabled, ACMEDeactivated
	Contacts    []string
	JWK         string // the public key
	Thumbprint  string // RFC 7638, base64url; unique per connector
	Terms       bool   // agreed to the terms of service
	Client      string // the address that registered it
	EABKeyID    int64  // 0 = none or deleted
	EABName     string
	EABUUID     string
	EABRevoked  bool
	EABNames    []string // see EABOptions
	EABProfiles []string
	Binding     string // the client's external account binding (JWS), "" = none
	Created     time.Time
	LastUsed    time.Time
	Orders      int
}

// ACMEOrder is an order with its account and certificate.
type ACMEOrder struct {
	ID          int64
	UUID        string
	ConnectorID int64
	AccountID   int64
	AccountUUID string
	Contacts    []string // the account's
	Status      string   // ACMEPending, ACMEReady, ACMEValid, ACMEInvalid
	Names       []ACMEName
	Profile     string        // the name of the connector's profile it was made with
	CAID        int64         // that profile's CA then, 0 = missing
	Validity    tmpl.Validity // that profile's lifetime then
	Asked       bool          // the client named the profile
	Replaces    string        // the certificate it renews, by its ID of RFC 9773, "" = none named
	RenewFrom   time.Time     // since when its certificate should be renewed early, zero = not
	RenewReason string        // and why: RenewRemoved, ...
	CAA         *ACMETry      // the last check of the CAA records, nil = none
	Created     time.Time
	Expires     time.Time
	Finished    time.Time
	Error       *ACMEProblem
	CertID      int64 // 0 = none or purged
	CertName    string
	CertTrashed bool
	CertExpires time.Time
	Serial      string // the certificate's, kept when it is purged

	Authorizations []*ACMEAuthorization // nil in lists
}

// Why a certificate should be renewed early, recorded with its order. All but
// RenewManual follow from a change of the connector's profiles.
const (
	RenewRemoved  = "removed"  // its profile was removed
	RenewCA       = "ca"       // its profile got another CA
	RenewLifetime = "lifetime" // its profile's lifetime was shortened
	RenewManual   = "manual"   // the administrator asked for it
)

// ACMEAuthorization is one name to be proven: for an order, or in advance
// for the later orders of the account.
type ACMEAuthorization struct {
	ID         int64
	UUID       string
	OrderID    int64 // 0 = in advance
	AccountID  int64
	Name       ACMEName // without the "*." of a wildcard
	Wildcard   bool
	Status     string // ACMEPending, ACMEValid, ACMEInvalid, ACMEDeactivated, ACMEExpired
	Expires    time.Time
	Validated  time.Time
	Method     string // the challenge type that proved it, or ACMEManual
	Challenges []*ACMEChallenge
}

// Advance reports whether the name is proven in advance, not for one order.
func (z *ACMEAuthorization) Advance() bool { return z.OrderID == 0 }

// Expired reports whether a name proven in advance is no proof any more:
// its status stays valid, for the orders that used it.
func (z *ACMEAuthorization) Expired(now time.Time) bool {
	return z.Advance() && z.Status == ACMEValid && !z.Expires.After(now)
}

// ACMEChallenge is one way to prove an authorization.
type ACMEChallenge struct {
	ID        int64
	UUID      string
	AuthzID   int64
	Type      string // "http-01", ...
	Token     string
	Status    string // ACMEPending, ACMEProcessing, ACMEValid, ACMEInvalid
	Error     *ACMEProblem
	Started   time.Time // the client asked for the check
	Round     time.Time // start of the current round of tries, zero between two
	NextTry   time.Time
	Validated time.Time
	Tries     []ACMETry

	// Of dns-persist-01, once the client asked for the check: the account's
	// address, and the domain above the name whose record it uses, "" for
	// that of the name.
	AccountURL, Ancestor string
}

// MaxACMETries is how many tries of a challenge are kept, the latest ones.
const MaxACMETries = 50

// ACMETry is one attempt to check a challenge.
type ACMETry struct {
	At     time.Time `json:"at"`
	Steps  []string  `json:"steps,omitempty"` // servers asked, addresses found, URLs fetched
	Result string    `json:"result"`          // "ok" or what went wrong
}

type acmeQuerier interface {
	querier
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// ACME reads and writes the tables of the ACME connectors. They are not
// part of the Snapshot, so that the clients' traffic does not reload it.
// Changes belong in a DB.Write transaction.
type ACME struct{ q acmeQuerier }

// ACME reads the ACME tables outside a transaction.
func (d *DB) ACME() ACME { return ACME{d.SQL} }

// ACME reads and writes the ACME tables in the transaction.
func (t *Tx) ACME() ACME { return ACME{t.Tx} }

func toJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func problemJSON(p *ACMEProblem) string {
	if p == nil {
		return ""
	}
	return toJSON(p)
}

func parseProblem(s string) *ACMEProblem {
	if s == "" {
		return nil
	}
	p := &ACMEProblem{}
	if json.Unmarshal([]byte(s), p) != nil {
		return nil
	}
	return p
}

// changed runs a guarded update and reports whether it applied.
func (a ACME) changed(ctx context.Context, query string, args ...any) (bool, error) {
	res, err := a.q.ExecContext(ctx, query, args...)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func (a ACME) insert(ctx context.Context, query string, args ...any) (int64, error) {
	res, err := a.q.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// --- External account binding keys ---

func (a ACME) eabKeys(ctx context.Context, where string, args ...any) ([]*ACMEEABKey, error) {
	rows, err := a.q.QueryContext(ctx, `SELECT k.id, k.uuid, k.connector, k.name, k.secret, k.created, k.used,
		k.expires, k.max_accounts, k.registered, k.names, k.profiles, k.last_used, k.revoked,
		(SELECT COUNT(*) FROM acme_accounts a WHERE a.binding_key = k.id)
		FROM acme_eab_keys k WHERE `+where+` ORDER BY k.id DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ACMEEABKey
	for rows.Next() {
		k := &ACMEEABKey{}
		var created, used, expires, last, revoked sql.NullString
		var names, profiles string
		if err := rows.Scan(&k.ID, &k.UUID, &k.ConnectorID, &k.Name, &k.Secret, &created, &used,
			&expires, &k.MaxAccounts, &k.Registered, &names, &profiles, &last, &revoked, &k.Accounts); err != nil {
			return nil, err
		}
		if err := errors.Join(json.Unmarshal([]byte(names), &k.Names), json.Unmarshal([]byte(profiles), &k.Profiles)); err != nil {
			return nil, err
		}
		k.Created, k.Used, k.Expires = parseTime(created), parseTime(used), parseTime(expires)
		k.LastUsed, k.Revoked = parseTime(last), parseTime(revoked)
		out = append(out, k)
	}
	return out, rows.Err()
}

// first returns the only element, nil without one.
func first[T any](l []*T, err error) (*T, error) {
	if err != nil || len(l) == 0 {
		return nil, err
	}
	return l[0], nil
}

// EABKeys lists a connector's keys, newest first.
func (a ACME) EABKeys(ctx context.Context, connectorID int64) ([]*ACMEEABKey, error) {
	return a.eabKeys(ctx, "k.connector=?", connectorID)
}

// SealedEABKeys lists the keys of every connector that still hold a secret.
func (a ACME) SealedEABKeys(ctx context.Context) ([]*ACMEEABKey, error) {
	return a.eabKeys(ctx, "k.secret IS NOT NULL")
}

// EABKey returns a connector's key by its key ID, nil without one.
func (a ACME) EABKey(ctx context.Context, connectorID int64, uuid string) (*ACMEEABKey, error) {
	return first(a.eabKeys(ctx, "k.connector=? AND k.uuid=?", connectorID, uuid))
}

// InsertEABKey stores a key; its UUID is set by the caller, who sealed the
// secret for it.
func (a ACME) InsertEABKey(ctx context.Context, k *ACMEEABKey) (err error) {
	k.Created = time.Now()
	k.ID, err = a.insert(ctx, `INSERT INTO acme_eab_keys (uuid, connector, name, secret, created, expires, max_accounts, names, profiles)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, k.UUID, k.ConnectorID, k.Name, k.Secret, fmtTime(k.Created), optTime(k.Expires),
		k.MaxAccounts, listJSON(k.Names), listJSON(k.Profiles))
	return err
}

// eabSpent takes the secret of a key that has registered all the accounts it
// may.
const eabSpent = "UPDATE acme_eab_keys SET used=?, secret=NULL WHERE id=? AND used IS NULL AND max_accounts > 0 AND registered >= max_accounts"

// SetEABOptions changes the name and the limits of a key that is not
// revoked. One that has registered all accounts it may has no secret any
// more: its number of accounts stays. So does that of one that now has.
func (a ACME) SetEABOptions(ctx context.Context, id int64, name string, o EABOptions, now time.Time) (bool, error) {
	ok, err := a.changed(ctx, `UPDATE acme_eab_keys SET name=?, expires=?, names=?, profiles=?,
		max_accounts = CASE WHEN used IS NULL THEN ? ELSE max_accounts END WHERE id=? AND revoked IS NULL`,
		name, optTime(o.Expires), listJSON(o.Names), listJSON(o.Profiles), o.MaxAccounts, id)
	if !ok || err != nil {
		return ok, err
	}
	_, err = a.q.ExecContext(ctx, eabSpent, fmtTime(now), id)
	return true, err
}

// RevokeEABKey ends a key for good and erases its secret; false when it was
// revoked already.
func (a ACME) RevokeEABKey(ctx context.Context, id int64, at time.Time) (bool, error) {
	return a.changed(ctx, "UPDATE acme_eab_keys SET revoked=?, used=COALESCE(used, ?), secret=NULL WHERE id=? AND revoked IS NULL",
		fmtTime(at), fmtTime(at), id)
}

// AccountsOfKey lists the accounts of a binding key, newest first.
func (a ACME) AccountsOfKey(ctx context.Context, keyID int64) ([]*ACMEAccount, error) {
	return a.accounts(ctx, "a.binding_key=?", keyID)
}

// UseEABKey counts an account that a key registers, and erases its secret
// with the last one; false when it registers no more.
func (a ACME) UseEABKey(ctx context.Context, id int64, at time.Time) (bool, error) {
	ok, err := a.changed(ctx, `UPDATE acme_eab_keys SET registered=registered+1, last_used=? WHERE id=? AND used IS NULL
		AND (expires IS NULL OR expires > ?)`, fmtTime(at), id, fmtTime(at))
	if !ok || err != nil {
		return ok, err
	}
	_, err = a.q.ExecContext(ctx, eabSpent, fmtTime(at), id)
	return true, err
}

// SetEABSecret replaces the sealed secret of a key that has one.
func (a ACME) SetEABSecret(ctx context.Context, id int64, secret []byte) error {
	_, err := a.q.ExecContext(ctx, "UPDATE acme_eab_keys SET secret=? WHERE id=? AND used IS NULL", secret, id)
	return err
}

// DeleteEABKey removes a key without accounts: theirs would lose its limits.
func (a ACME) DeleteEABKey(ctx context.Context, id int64) (bool, error) {
	return a.changed(ctx, "DELETE FROM acme_eab_keys WHERE id=? AND NOT EXISTS (SELECT 1 FROM acme_accounts WHERE binding_key=acme_eab_keys.id)", id)
}

// --- Accounts ---

func (a ACME) accounts(ctx context.Context, where string, args ...any) ([]*ACMEAccount, error) {
	rows, err := a.q.QueryContext(ctx, `SELECT a.id, a.uuid, a.connector, a.status, a.contacts, a.jwk, a.thumbprint, a.terms,
		a.client, a.binding_key, k.name, k.uuid, k.revoked IS NOT NULL, k.names, k.profiles, a.binding, a.created, a.last_used, (SELECT COUNT(*) FROM acme_orders o WHERE o.account = a.id)
		FROM acme_accounts a LEFT JOIN acme_eab_keys k ON k.id = a.binding_key WHERE `+where+` ORDER BY a.id DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ACMEAccount
	for rows.Next() {
		c := &ACMEAccount{}
		var contacts string
		var key sql.NullInt64
		var name, uuid, names, profiles, created, used sql.NullString
		if err := rows.Scan(&c.ID, &c.UUID, &c.ConnectorID, &c.Status, &contacts, &c.JWK, &c.Thumbprint, &c.Terms,
			&c.Client, &key, &name, &uuid, &c.EABRevoked, &names, &profiles, &c.Binding, &created, &used, &c.Orders); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(contacts), &c.Contacts); err != nil {
			return nil, err
		}
		c.EABKeyID, c.EABName, c.EABUUID = key.Int64, name.String, uuid.String
		if key.Valid {
			if err := errors.Join(json.Unmarshal([]byte(names.String), &c.EABNames), json.Unmarshal([]byte(profiles.String), &c.EABProfiles)); err != nil {
				return nil, err
			}
		}
		c.Created, c.LastUsed = parseTime(created), parseTime(used)
		out = append(out, c)
	}
	return out, rows.Err()
}

// Accounts lists a connector's accounts, newest first.
func (a ACME) Accounts(ctx context.Context, connectorID int64) ([]*ACMEAccount, error) {
	return a.accounts(ctx, "a.connector=?", connectorID)
}

// Account returns a connector's account by its UUID, nil without one.
func (a ACME) Account(ctx context.Context, connectorID int64, uuid string) (*ACMEAccount, error) {
	return first(a.accounts(ctx, "a.connector=? AND a.uuid=?", connectorID, uuid))
}

// AccountByKey returns a connector's account by its key's thumbprint, nil
// without one.
func (a ACME) AccountByKey(ctx context.Context, connectorID int64, thumbprint string) (*ACMEAccount, error) {
	return first(a.accounts(ctx, "a.connector=? AND a.thumbprint=?", connectorID, thumbprint))
}

func acmeKeyErr(err error) error {
	if err != nil && strings.Contains(err.Error(), "acme_accounts.thumbprint") {
		return ErrACMEKeyInUse
	}
	return err
}

func contactsJSON(l []string) string { return listJSON(l) }

func listJSON(l []string) string {
	if l == nil {
		l = []string{}
	}
	return toJSON(l)
}

// InsertAccount stores a new valid account and sets its ID, UUID and dates.
func (a ACME) InsertAccount(ctx context.Context, c *ACMEAccount) error {
	u, err := NewUUID()
	if err != nil {
		return err
	}
	now := time.Now()
	c.UUID, c.Status, c.Created, c.LastUsed = u, ACMEValid, now, now
	c.ID, err = a.insert(ctx, `INSERT INTO acme_accounts (uuid, connector, status, contacts, jwk, thumbprint, terms, client,
		binding_key, binding, created, last_used) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, u, c.ConnectorID, c.Status,
		contactsJSON(c.Contacts), c.JWK, c.Thumbprint, c.Terms, c.Client, nullID(c.EABKeyID), c.Binding, fmtTime(now), fmtTime(now))
	return acmeKeyErr(err)
}

// SetAccountStatus changes an account's status from one to another; false
// when it was not in the first. Without its binding key no account becomes
// valid again.
func (a ACME) SetAccountStatus(ctx context.Context, id int64, from, to string) (bool, error) {
	return a.changed(ctx, `UPDATE acme_accounts SET status=? WHERE id=? AND status=? AND (? <> 'valid'
		OR NOT EXISTS (SELECT 1 FROM acme_eab_keys k WHERE k.id = acme_accounts.binding_key AND k.revoked IS NOT NULL))`, to, id, from, to)
}

// SetAccountContacts replaces a valid account's contacts.
func (a ACME) SetAccountContacts(ctx context.Context, id int64, contacts []string) (bool, error) {
	return a.changed(ctx, "UPDATE acme_accounts SET contacts=? WHERE id=? AND status='valid'", contactsJSON(contacts), id)
}

// SetAccountTerms records that a valid account agreed to the terms.
func (a ACME) SetAccountTerms(ctx context.Context, id int64) (bool, error) {
	return a.changed(ctx, "UPDATE acme_accounts SET terms=1 WHERE id=? AND status='valid'", id)
}

// SetAccountKey replaces a valid account's key old; ErrACMEKeyInUse when
// another account has the new one.
func (a ACME) SetAccountKey(ctx context.Context, id int64, old, jwk, thumbprint string) (bool, error) {
	ok, err := a.changed(ctx, "UPDATE acme_accounts SET jwk=?, thumbprint=? WHERE id=? AND status='valid' AND thumbprint=?",
		jwk, thumbprint, id, old)
	return ok, acmeKeyErr(err)
}

// BindAccount records the external account binding of an account without
// one.
func (a ACME) BindAccount(ctx context.Context, id, eabKeyID int64, binding string) (bool, error) {
	return a.changed(ctx, "UPDATE acme_accounts SET binding_key=?, binding=? WHERE id=? AND binding=''", nullID(eabKeyID), binding, id)
}

// TouchAccount records that an account was used.
func (a ACME) TouchAccount(ctx context.Context, id int64, at time.Time) error {
	_, err := a.q.ExecContext(ctx, "UPDATE acme_accounts SET last_used=? WHERE id=?", fmtTime(at), id)
	return err
}

// DeleteAccount removes an account with its orders; their certificates stay.
func (a ACME) DeleteAccount(ctx context.Context, id int64) (bool, error) {
	return a.changed(ctx, "DELETE FROM acme_accounts WHERE id=?", id)
}

// Counts returns how many accounts, orders and binding keys a connector has.
func (a ACME) Counts(ctx context.Context, connectorID int64) (accounts, orders, keys int, err error) {
	err = a.q.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM acme_accounts WHERE connector=?1),
		(SELECT COUNT(*) FROM acme_orders WHERE connector=?1),
		(SELECT COUNT(*) FROM acme_eab_keys WHERE connector=?1)`, connectorID).Scan(&accounts, &orders, &keys)
	return accounts, orders, keys, err
}

// --- Orders ---

func (a ACME) orders(ctx context.Context, where, tail string, args ...any) ([]*ACMEOrder, error) {
	rows, err := a.q.QueryContext(ctx, `SELECT o.id, o.uuid, o.connector, o.account, a.uuid, a.contacts, o.status, o.names, o.created,
		o.expires, o.finished, o.error, i.id, i.name, i.trashed, c.not_after, o.serial,
		o.profile, o.ca, o.valid_n, o.valid_unit, o.asked, o.replaces, o.renew_from, o.renew_reason, o.caa
		FROM acme_orders o JOIN acme_accounts a ON a.id = o.account
		LEFT JOIN items i ON i.id = o.cert LEFT JOIN certs c ON c.item = o.cert WHERE `+where+` ORDER BY o.id DESC`+tail, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ACMEOrder
	for rows.Next() {
		o := &ACMEOrder{}
		var contacts, names, problem, caa string
		var cert, ca sql.NullInt64
		var created, expires, finished, certName, trashed, certExpires, renew sql.NullString
		if err := rows.Scan(&o.ID, &o.UUID, &o.ConnectorID, &o.AccountID, &o.AccountUUID, &contacts, &o.Status, &names, &created,
			&expires, &finished, &problem, &cert, &certName, &trashed, &certExpires, &o.Serial,
			&o.Profile, &ca, &o.Validity.N, &o.Validity.Unit, &o.Asked, &o.Replaces, &renew, &o.RenewReason, &caa); err != nil {
			return nil, err
		}
		if err := errors.Join(json.Unmarshal([]byte(contacts), &o.Contacts), json.Unmarshal([]byte(names), &o.Names)); err != nil {
			return nil, err
		}
		if caa != "" {
			o.CAA = &ACMETry{}
			if err := json.Unmarshal([]byte(caa), o.CAA); err != nil {
				return nil, err
			}
		}
		o.Created, o.Expires, o.Finished = parseTime(created), parseTime(expires), parseTime(finished)
		o.Error, o.CAID, o.RenewFrom = parseProblem(problem), ca.Int64, parseTime(renew)
		o.CertID, o.CertName, o.CertTrashed, o.CertExpires = cert.Int64, certName.String, trashed.Valid, parseTime(certExpires)
		out = append(out, o)
	}
	return out, rows.Err()
}

// ACMEOrderFilter selects orders of a connector.
type ACMEOrderFilter struct {
	ConnectorID int64
	AccountID   int64  // 0 = every account
	Status      string // "" = every status
	Before      int64  // only orders with a smaller ID, 0 = from the newest
	Limit       int
}

// Orders lists orders without their authorizations, newest first.
func (a ACME) Orders(ctx context.Context, f ACMEOrderFilter) ([]*ACMEOrder, error) {
	where, args := "o.connector=?", []any{f.ConnectorID}
	if f.AccountID != 0 {
		where, args = where+" AND o.account=?", append(args, f.AccountID)
	}
	if f.Status != "" {
		where, args = where+" AND o.status=?", append(args, f.Status)
	}
	if f.Before != 0 {
		where, args = where+" AND o.id<?", append(args, f.Before)
	}
	return a.orders(ctx, where, " LIMIT ?", append(args, f.Limit)...)
}

func (a ACME) order(ctx context.Context, where string, args ...any) (*ACMEOrder, error) {
	o, err := first(a.orders(ctx, where, " LIMIT 1", args...))
	if err != nil || o == nil {
		return nil, err
	}
	return o, a.loadAuthorizations(ctx, o)
}

// Order returns a connector's order with its authorizations and their
// challenges, nil without one.
func (a ACME) Order(ctx context.Context, connectorID int64, uuid string) (*ACMEOrder, error) {
	return a.order(ctx, "o.connector=? AND o.uuid=?", connectorID, uuid)
}

// OrderByID is Order by row ID.
func (a ACME) OrderByID(ctx context.Context, id int64) (*ACMEOrder, error) {
	return a.order(ctx, "o.id=?", id)
}

// OrderByCert returns the order a certificate was issued for, nil without
// one.
func (a ACME) OrderByCert(ctx context.Context, connectorID, certID int64) (*ACMEOrder, error) {
	return a.order(ctx, "o.connector=? AND o.cert=?", connectorID, certID)
}

// ReplacedBy returns the order that replaces a certificate, given by its ID
// of RFC 9773, unless that order failed or ran out; nil without one.
func (a ACME) ReplacedBy(ctx context.Context, connectorID int64, certID string, now time.Time) (*ACMEOrder, error) {
	return first(a.orders(ctx, `o.connector=? AND o.replaces=? AND o.replaces<>'' AND
		(o.status='valid' OR o.status IN ('pending', 'ready') AND o.expires>?)`, " LIMIT 1", connectorID, certID, fmtTime(now)))
}

// IssuedOrder is a finished order with what decides whether its certificate,
// which is live and still valid, should be renewed early.
type IssuedOrder struct {
	ID          int64
	Profile     string
	Asked       bool
	RenewReason string
	IssuerID    int64 // the CA of the certificate, 0 = purged
	NotAfter    time.Time
}

// IssuedOrders lists a connector's finished orders whose certificates are
// neither expired nor in the trash.
func (a ACME) IssuedOrders(ctx context.Context, connectorID int64, now time.Time) ([]IssuedOrder, error) {
	rows, err := a.q.QueryContext(ctx, `SELECT o.id, o.profile, o.asked, o.renew_reason, c.issuer, c.not_after `+issuedFrom, connectorID, fmtTime(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IssuedOrder
	for rows.Next() {
		var o IssuedOrder
		var issuer sql.NullInt64
		var until sql.NullString
		if err := rows.Scan(&o.ID, &o.Profile, &o.Asked, &o.RenewReason, &issuer, &until); err != nil {
			return nil, err
		}
		o.IssuerID, o.NotAfter = issuer.Int64, parseTime(until)
		out = append(out, o)
	}
	return out, rows.Err()
}

const issuedFrom = `FROM acme_orders o JOIN certs c ON c.item = o.cert JOIN items i ON i.id = o.cert
	WHERE o.connector=? AND o.status='valid' AND i.trashed IS NULL AND c.not_after>?`

// SetRenewal records since when and why an order's certificate should be
// renewed early; a zero time takes it back.
func (a ACME) SetRenewal(ctx context.Context, orderID int64, from time.Time, reason string) error {
	var at any
	if !from.IsZero() {
		at = fmtTime(from)
	}
	_, err := a.q.ExecContext(ctx, "UPDATE acme_orders SET renew_from=?, renew_reason=? WHERE id=?", at, reason, orderID)
	return err
}

// RequestRenewal has the certificates of a connector renewed early: all, those
// whose clients get the profile p, or that of the order, unless they are nil
// and 0. One that should be already keeps its date. It returns how many there
// are.
func (a ACME) RequestRenewal(ctx context.Context, connectorID int64, p *ACMEProfile, orderID int64, now time.Time) (int, error) {
	if p == nil {
		p = &ACMEProfile{}
	}
	res, err := a.q.ExecContext(ctx, `UPDATE acme_orders SET renew_from=COALESCE(renew_from, ?), renew_reason=?
		WHERE id IN (SELECT o.id `+issuedFrom+` AND (?='' OR o.asked=1 AND o.profile=? OR o.asked=0 AND ?) AND (?=0 OR o.id=?))`,
		fmtTime(now), RenewManual, connectorID, fmtTime(now), p.Name, p.Name, p.Default, orderID, orderID)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}

// loadAuthorizations adds an order's authorizations: its own and the
// proofs it uses.
func (a ACME) loadAuthorizations(ctx context.Context, o *ACMEOrder) (err error) {
	o.Authorizations, err = a.authorizations(ctx, `z.id IN (SELECT id FROM acme_authorizations WHERE order_id=?1
		UNION ALL SELECT authorization FROM acme_order_proofs WHERE order_id=?1)`, "", o.ID)
	return err
}

// authzFrom joins an authorization z with its account a.
const authzFrom = ` FROM acme_authorizations z LEFT JOIN acme_orders o ON o.id = z.order_id
	JOIN acme_accounts a ON a.id = COALESCE(z.account, o.account) `

// authorizations lists the authorizations that match where, by ID, with
// their challenges.
func (a ACME) authorizations(ctx context.Context, where, tail string, args ...any) ([]*ACMEAuthorization, error) {
	rows, err := a.q.QueryContext(ctx, `SELECT z.id, z.uuid, z.order_id, a.id, z.type, z.value, z.wildcard, z.status, z.expires,
		z.validated, z.method`+authzFrom+`WHERE `+where+` ORDER BY z.id`+tail, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ACMEAuthorization
	byID := map[int64]*ACMEAuthorization{}
	ids := []int64{}
	for rows.Next() {
		z := &ACMEAuthorization{}
		var order sql.NullInt64
		var expires, validated sql.NullString
		if err := rows.Scan(&z.ID, &z.UUID, &order, &z.AccountID, &z.Name.Type, &z.Name.Value, &z.Wildcard, &z.Status, &expires,
			&validated, &z.Method); err != nil {
			return nil, err
		}
		z.OrderID, z.Expires, z.Validated = order.Int64, parseTime(expires), parseTime(validated)
		byID[z.ID] = z
		ids = append(ids, z.ID)
		out = append(out, z)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	rows, err = a.q.QueryContext(ctx, `SELECT id, uuid, authorization, type, token, status, error, started, round, next_try, validated, tries,
		account_url, ancestor FROM acme_challenges WHERE authorization IN (SELECT value FROM json_each(?)) ORDER BY id`, toJSON(ids))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		c := &ACMEChallenge{}
		var problem, tries string
		var started, round, next, validated sql.NullString
		if err := rows.Scan(&c.ID, &c.UUID, &c.AuthzID, &c.Type, &c.Token, &c.Status, &problem, &started, &round, &next, &validated,
			&tries, &c.AccountURL, &c.Ancestor); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(tries), &c.Tries); err != nil {
			return nil, err
		}
		c.Error = parseProblem(problem)
		c.Started, c.Round, c.NextTry, c.Validated = parseTime(started), parseTime(round), parseTime(next), parseTime(validated)
		byID[c.AuthzID].Challenges = append(byID[c.AuthzID].Challenges, c)
	}
	return out, rows.Err()
}

// Authorization returns an authorization of a connector's account with its
// challenges, nil without one.
func (a ACME) Authorization(ctx context.Context, connectorID int64, uuid string) (*ACMEAuthorization, error) {
	return first(a.authorizations(ctx, "z.uuid=? AND a.connector=?", "", uuid, connectorID))
}

// AuthorizationByID is Authorization by row ID.
func (a ACME) AuthorizationByID(ctx context.Context, id int64) (*ACMEAuthorization, error) {
	return first(a.authorizations(ctx, "z.id=?", "", id))
}

// AuthorizationByChallenge returns the authorization a challenge can prove.
func (a ACME) AuthorizationByChallenge(ctx context.Context, connectorID int64, uuid string) (*ACMEAuthorization, error) {
	return first(a.authorizations(ctx, "z.id=(SELECT authorization FROM acme_challenges WHERE uuid=?) AND a.connector=?", "",
		uuid, connectorID))
}

// PreAuthorizations lists what an account proved or proves in advance,
// newest first.
func (a ACME) PreAuthorizations(ctx context.Context, accountID int64, limit int) ([]*ACMEAuthorization, error) {
	return a.authorizations(ctx, "z.account=?", " DESC LIMIT ?", accountID, limit)
}

// Proofs lists the names an account has proven in advance, with a proof
// that is valid until after the given time; the one valid longest first.
func (a ACME) Proofs(ctx context.Context, accountID int64, after time.Time) ([]*ACMEAuthorization, error) {
	l, err := a.authorizations(ctx, "z.account=? AND z.status='valid' AND z.expires>?", "", accountID, fmtTime(after))
	slices.SortStableFunc(l, func(x, y *ACMEAuthorization) int { return y.Expires.Compare(x.Expires) })
	return l, err
}

// OpenOrders counts an account's orders that are pending or ready, and the
// names it is yet to prove in advance.
func (a ACME) OpenOrders(ctx context.Context, accountID int64) (n int, err error) {
	err = a.q.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM acme_orders WHERE account=?1 AND status IN ('pending', 'ready'))
		+ (SELECT COUNT(*) FROM acme_authorizations WHERE account=?1 AND status='pending')`, accountID).Scan(&n)
	return n, err
}

// InsertOrder stores a pending order with its authorizations and their
// challenges, and sets their IDs, UUIDs, status and creation date.
// Authorizations that have an ID are proofs the order uses: it is false
// when one of them is not valid (any more).
func (a ACME) InsertOrder(ctx context.Context, o *ACMEOrder) (ok bool, err error) {
	if o.UUID, err = NewUUID(); err != nil {
		return false, err
	}
	o.Status, o.Created = ACMEPending, time.Now()
	if o.ID, err = a.insert(ctx, `INSERT INTO acme_orders (uuid, connector, account, status, names, created, expires,
		profile, ca, valid_n, valid_unit, asked, replaces) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, o.UUID, o.ConnectorID, o.AccountID, o.Status, toJSON(o.Names), fmtTime(o.Created),
		fmtTime(o.Expires), o.Profile, nullID(o.CAID), o.Validity.N, o.Validity.Unit, o.Asked, o.Replaces); err != nil {
		return false, err
	}
	for _, z := range o.Authorizations {
		if z.ID != 0 {
			if ok, err := a.changed(ctx, `INSERT INTO acme_order_proofs (order_id, authorization) SELECT ?, id FROM acme_authorizations
				WHERE id=? AND account=? AND status='valid' AND expires>=?`, o.ID, z.ID, o.AccountID, fmtTime(o.Expires)); err != nil || !ok {
				return false, err
			}
			continue
		}
		z.OrderID, z.AccountID, z.Expires = o.ID, o.AccountID, o.Expires
		if err := a.InsertAuthorization(ctx, z); err != nil {
			return false, err
		}
	}
	if ready, err := a.ReadyOrder(ctx, o.ID); err != nil {
		return false, err
	} else if ready {
		o.Status = ACMEReady
	}
	return true, nil
}

// InsertAuthorization stores an authorization, for its order or in advance,
// with its challenges, and sets their IDs, UUIDs and status: pending, or
// valid when one of the challenges is.
func (a ACME) InsertAuthorization(ctx context.Context, z *ACMEAuthorization) (err error) {
	if z.UUID, err = NewUUID(); err != nil {
		return err
	}
	z.Status = ACMEPending
	var account, validated any
	for _, c := range z.Challenges {
		if c.Status == ACMEValid {
			z.Status, z.Method, z.Validated = ACMEValid, c.Type, c.Validated
			validated = fmtTime(c.Validated)
		}
	}
	if z.Advance() {
		account = z.AccountID
	}
	if z.ID, err = a.insert(ctx, `INSERT INTO acme_authorizations (uuid, order_id, account, type, value, wildcard, status, expires,
		validated, method) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, z.UUID, nullID(z.OrderID), account, z.Name.Type, z.Name.Value,
		z.Wildcard, z.Status, fmtTime(z.Expires), validated, z.Method); err != nil {
		return err
	}
	for _, c := range z.Challenges {
		if c.UUID, err = NewUUID(); err != nil {
			return err
		}
		c.AuthzID = z.ID
		var validated any
		if c.Status == ACMEValid {
			validated = fmtTime(c.Validated)
		} else {
			c.Status = ACMEPending
		}
		if c.Tries == nil {
			c.Tries = []ACMETry{}
		}
		if c.ID, err = a.insert(ctx, `INSERT INTO acme_challenges (uuid, authorization, type, token, status, validated, tries)
			VALUES (?, ?, ?, ?, ?, ?, ?)`, c.UUID, c.AuthzID, c.Type, c.Token, c.Status, validated, toJSON(c.Tries)); err != nil {
			return err
		}
	}
	return nil
}

// ReadyOrder makes a pending order ready when all its authorizations and
// the proofs it uses are valid.
func (a ACME) ReadyOrder(ctx context.Context, id int64) (bool, error) {
	return a.changed(ctx, `UPDATE acme_orders SET status='ready' WHERE id=? AND status='pending'
		AND NOT EXISTS (SELECT 1 FROM acme_authorizations WHERE order_id=acme_orders.id AND status<>'valid')
		AND NOT EXISTS (SELECT 1 FROM acme_order_proofs p JOIN acme_authorizations z ON z.id = p.authorization
			WHERE p.order_id=acme_orders.id AND z.status<>'valid')`, id)
}

// FinishOrder records the certificate issued for a ready order. False when
// the order is not ready, has expired or its account is not valid (any
// more).
func (a ACME) FinishOrder(ctx context.Context, id, certID int64, serial string, now time.Time) (bool, error) {
	return a.changed(ctx, `UPDATE acme_orders SET status='valid', cert=?, serial=?, finished=? WHERE id=? AND status='ready' AND expires>?
		AND EXISTS (SELECT 1 FROM acme_accounts a WHERE a.id=acme_orders.account AND a.status='valid')`,
		certID, serial, fmtTime(now), id, fmtTime(now))
}

// closeOrders makes the open (pending or ready) orders that match where
// invalid, for the reason p; their open authorizations get the status
// authz and their running checks end. It returns how many there were.
func (a ACME) closeOrders(ctx context.Context, p *ACMEProblem, authz string, now time.Time, where string, args ...any) (int, error) {
	rows, err := a.q.QueryContext(ctx, "SELECT id FROM acme_orders WHERE status IN ('pending', 'ready') AND "+where, args...)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return 0, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	rows.Close()
	for _, id := range ids {
		if err := errors.Join(
			a.exec(ctx, "UPDATE acme_orders SET status='invalid', finished=?, error=? WHERE id=?", fmtTime(now), problemJSON(p), id),
			a.exec(ctx, `UPDATE acme_challenges SET status='invalid', next_try=NULL WHERE status='processing'
				AND authorization IN (SELECT id FROM acme_authorizations WHERE order_id=?)`, id),
			a.exec(ctx, "UPDATE acme_authorizations SET status=? WHERE order_id=? AND status='pending'", authz, id),
		); err != nil {
			return 0, err
		}
	}
	return len(ids), nil
}

func (a ACME) exec(ctx context.Context, query string, args ...any) error {
	_, err := a.q.ExecContext(ctx, query, args...)
	return err
}

// CloseOrder makes one open order invalid; false when it is not open.
func (a ACME) CloseOrder(ctx context.Context, id int64, p *ACMEProblem, now time.Time) (bool, error) {
	n, err := a.closeOrders(ctx, p, ACMEDeactivated, now, "id=?", id)
	return n > 0, err
}

// CloseAccountOrders makes an account's open orders invalid and ends what
// it is yet to prove in advance.
func (a ACME) CloseAccountOrders(ctx context.Context, accountID int64, p *ACMEProblem, now time.Time) (int, error) {
	if _, err := a.closeAdvance(ctx, ACMEDeactivated, "account=?", accountID); err != nil {
		return 0, err
	}
	return a.closeOrders(ctx, p, ACMEDeactivated, now, "account=?", accountID)
}

// CloseProofOrders makes the open orders invalid that need an
// authorization: the one it is for, or those that use it as a proof.
func (a ACME) CloseProofOrders(ctx context.Context, z *ACMEAuthorization, p *ACMEProblem, now time.Time) (int, error) {
	return a.closeOrders(ctx, p, ACMEDeactivated, now, "(id=? OR id IN (SELECT order_id FROM acme_order_proofs WHERE authorization=?))",
		z.OrderID, z.ID)
}

// closeAdvance gives the pending authorizations in advance that match where
// a new status and ends their running checks.
func (a ACME) closeAdvance(ctx context.Context, status, where string, args ...any) (int, error) {
	where = "account IS NOT NULL AND status='pending' AND " + where
	if err := a.exec(ctx, `UPDATE acme_challenges SET status='invalid', next_try=NULL WHERE status='processing'
		AND authorization IN (SELECT id FROM acme_authorizations WHERE `+where+")", args...); err != nil {
		return 0, err
	}
	res, err := a.q.ExecContext(ctx, "UPDATE acme_authorizations SET status=? WHERE "+where, append([]any{status}, args...)...)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}

// ExpiredOrders counts the open orders, and the names yet to be proven in
// advance, whose time is up.
func (a ACME) ExpiredOrders(ctx context.Context, now time.Time) (n int, err error) {
	err = a.q.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM acme_orders WHERE status IN ('pending', 'ready') AND expires<=?1)
		+ (SELECT COUNT(*) FROM acme_authorizations WHERE account IS NOT NULL AND status='pending' AND expires<=?1)`, fmtTime(now)).Scan(&n)
	return n, err
}

// ExpireAuthorizations ends the names yet to be proven in advance whose
// time is up.
func (a ACME) ExpireAuthorizations(ctx context.Context, now time.Time) (int, error) {
	return a.closeAdvance(ctx, ACMEExpired, "expires<=?", fmtTime(now))
}

// DeleteOldAuthorizations removes what a connector's accounts proved, or
// did not prove, in advance and that expired before the given time; not
// while an order shows it.
func (a ACME) DeleteOldAuthorizations(ctx context.Context, connectorID int64, before time.Time) (int, error) {
	res, err := a.q.ExecContext(ctx, `DELETE FROM acme_authorizations WHERE account IN (SELECT id FROM acme_accounts WHERE connector=?)
		AND expires<? AND NOT EXISTS (SELECT 1 FROM acme_order_proofs WHERE authorization=acme_authorizations.id)`,
		connectorID, fmtTime(before))
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}

// ExpireOrders makes the open orders of every connector invalid whose time
// is up.
func (a ACME) ExpireOrders(ctx context.Context, p *ACMEProblem, now time.Time) (int, error) {
	return a.closeOrders(ctx, p, ACMEExpired, now, "expires<=?", fmtTime(now))
}

// DeleteOrder removes an order; its certificate stays.
func (a ACME) DeleteOrder(ctx context.Context, id int64) (bool, error) {
	return a.changed(ctx, "DELETE FROM acme_orders WHERE id=?", id)
}

// DeleteOldOrders removes a connector's orders that finished before the
// given time. An order whose certificate is still valid at now stays: it
// links the certificate to the account that may revoke it.
func (a ACME) DeleteOldOrders(ctx context.Context, connectorID int64, before, now time.Time) (int, error) {
	res, err := a.q.ExecContext(ctx, `DELETE FROM acme_orders WHERE connector=? AND finished<?
		AND NOT EXISTS (SELECT 1 FROM certs c WHERE c.item=acme_orders.cert AND c.not_after>?)`, connectorID, fmtTime(before), fmtTime(now))
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}

// ExpiredCerts lists a connector's certificates outside the trash that
// expired before the given time, oldest first.
func (a ACME) ExpiredCerts(ctx context.Context, connectorID int64, before time.Time, limit int) ([]int64, error) {
	rows, err := a.q.QueryContext(ctx, `SELECT c.item FROM certs c JOIN items i ON i.id = c.item
		WHERE c.connector=? AND i.trashed IS NULL AND c.not_after<? ORDER BY c.not_after LIMIT ?`, connectorID, fmtTime(before), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ValidCerts lists the certificates outside the trash that an account's
// orders got and that are still valid at now.
func (a ACME) ValidCerts(ctx context.Context, accountID int64, now time.Time) ([]int64, error) {
	rows, err := a.q.QueryContext(ctx, `SELECT c.item FROM acme_orders o JOIN certs c ON c.item = o.cert JOIN items i ON i.id = c.item
		WHERE o.account=? AND i.trashed IS NULL AND c.not_after>? ORDER BY c.item`, accountID, fmtTime(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ProvenNames lists the names an account has valid, unexpired
// authorizations for; wildcards with their "*.".
func (a ACME) ProvenNames(ctx context.Context, accountID int64, now time.Time) ([]ACMEName, error) {
	rows, err := a.q.QueryContext(ctx, `SELECT DISTINCT z.type, z.value, z.wildcard`+authzFrom+`
		WHERE a.id=? AND z.status='valid' AND z.expires>?`, accountID, fmtTime(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ACMEName
	for rows.Next() {
		var n ACMEName
		var wild bool
		if err := rows.Scan(&n.Type, &n.Value, &wild); err != nil {
			return nil, err
		}
		if wild {
			n.Value = "*." + n.Value
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// --- Authorizations and challenges ---

// ValidateAuthorization makes a pending authorization valid until expires,
// by a challenge of the type method.
func (a ACME) ValidateAuthorization(ctx context.Context, id int64, method string, expires, now time.Time) (bool, error) {
	return a.changed(ctx, "UPDATE acme_authorizations SET status='valid', method=?, expires=?, validated=? WHERE id=? AND status='pending'",
		method, fmtTime(expires), fmtTime(now), id)
}

// ShortenOrder makes an open order end with a proof that ends earlier.
func (a ACME) ShortenOrder(ctx context.Context, id int64, expires time.Time) error {
	return a.exec(ctx, "UPDATE acme_orders SET expires=?1 WHERE id=?2 AND expires>?1 AND status IN ('pending', 'ready')", fmtTime(expires), id)
}

// SetCAA records the last check of the CAA records of an order's names.
func (a ACME) SetCAA(ctx context.Context, orderID int64, t ACMETry) error {
	return a.exec(ctx, "UPDATE acme_orders SET caa=? WHERE id=?", toJSON(t), orderID)
}

// SetPersist records what a client uses to answer a dns-persist-01
// challenge that is open: the address of its account, and the domain above
// the name whose record it chose. The first choice stays: false for
// another one.
func (a ACME) SetPersist(ctx context.Context, id int64, accountURL, ancestor string) (bool, error) {
	return a.changed(ctx, `UPDATE acme_challenges SET account_url=?1, ancestor=?2 WHERE id=?3 AND (account_url='' OR ancestor=?2)
		AND status IN ('pending', 'processing')`, accountURL, ancestor, id)
}

// DeactivateAuthorization ends a pending or valid authorization and its
// running checks.
func (a ACME) DeactivateAuthorization(ctx context.Context, id int64) (bool, error) {
	ok, err := a.changed(ctx, "UPDATE acme_authorizations SET status='deactivated' WHERE id=? AND status IN ('pending', 'valid')", id)
	if !ok || err != nil {
		return false, err
	}
	return true, a.exec(ctx, "UPDATE acme_challenges SET status='invalid', next_try=NULL WHERE authorization=? AND status='processing'", id)
}

// AcceptAuthorizations makes an order's pending authorizations valid by
// hand; running checks stop.
func (a ACME) AcceptAuthorizations(ctx context.Context, orderID int64, now time.Time) error {
	return errors.Join(
		a.exec(ctx, `UPDATE acme_challenges SET status='pending', next_try=NULL WHERE status='processing'
			AND authorization IN (SELECT id FROM acme_authorizations WHERE order_id=?)`, orderID),
		a.exec(ctx, "UPDATE acme_authorizations SET status='valid', method=?, validated=? WHERE order_id=? AND status='pending'",
			ACMEManual, fmtTime(now), orderID))
}

// StartChallenge asks for a challenge to be checked, or, between two
// rounds of tries, for the next one to begin now. False when a round runs,
// or the authorization or its order is closed.
func (a ACME) StartChallenge(ctx context.Context, id int64, now time.Time) (bool, error) {
	return a.changed(ctx, `UPDATE acme_challenges SET status='processing', started=COALESCE(started, ?1), round=?1, next_try=?1 WHERE id=?2
		AND (status='pending' OR status='processing' AND round IS NULL AND next_try>?1)
		AND EXISTS (SELECT 1 FROM acme_authorizations z LEFT JOIN acme_orders o ON o.id = z.order_id
			WHERE z.id=acme_challenges.authorization AND z.status='pending' AND z.expires>?1 AND (o.id IS NULL OR o.status='pending'))`,
		fmtTime(now), id)
}

// ACMEDue is a challenge whose check is due.
type ACMEDue struct {
	ChallengeID int64
	AuthzID     int64
	AccountID   int64
	ConnectorID int64
	Thumbprint  string // the account key's
}

// DueChallenges lists the challenges to check at now, longest waiting
// first, at most perAccount of an account and limit in all.
func (a ACME) DueChallenges(ctx context.Context, now time.Time, perAccount, limit int) ([]ACMEDue, error) {
	rows, err := a.q.QueryContext(ctx, `SELECT id, authz, account, connector, thumbprint FROM (
		SELECT c.id, z.id AS authz, a.id AS account, a.connector, a.thumbprint, c.next_try,
			row_number() OVER (PARTITION BY a.id ORDER BY c.next_try, c.id) AS n
		`+authzFrom+`JOIN acme_challenges c ON c.authorization = z.id WHERE c.status='processing' AND c.next_try<=?)
		WHERE n<=? ORDER BY next_try, id LIMIT ?`, fmtTime(now), perAccount, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ACMEDue
	for rows.Next() {
		var d ACMEDue
		if err := rows.Scan(&d.ChallengeID, &d.AuthzID, &d.AccountID, &d.ConnectorID, &d.Thumbprint); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// NextChallenge is when the next challenge is due, zero for none.
func (a ACME) NextChallenge(ctx context.Context) (time.Time, error) {
	var next sql.NullString
	err := a.q.QueryRowContext(ctx, "SELECT min(next_try) FROM acme_challenges WHERE status='processing'").Scan(&next)
	return parseTime(next), err
}

// RecordTry stores the outcome of a check: the challenge's tries, its new
// status, the reason for a failure and, while it is processing, its round
// and the next try. False when the challenge is not being checked any more.
func (a ACME) RecordTry(ctx context.Context, c *ACMEChallenge) (bool, error) {
	var validated any
	if c.Status == ACMEValid {
		validated = fmtTime(c.Validated)
	}
	return a.changed(ctx, "UPDATE acme_challenges SET status=?, tries=?, error=?, round=?, next_try=?, validated=? WHERE id=? AND status='processing'",
		c.Status, toJSON(c.Tries), problemJSON(c.Error), optTime(c.Round), optTime(c.NextTry), validated, c.ID)
}
