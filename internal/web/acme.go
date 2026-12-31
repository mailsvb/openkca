package web

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mailsvb/openkca/internal/acme"
	"github.com/mailsvb/openkca/internal/acmeserver"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/store"
)

// The accounts, orders and binding keys of ACME connectors. They are not
// items: they live in tables of their own and are read when a page is
// shown.

const acmePageSize = 100

// acmeOrderStates are the states an order can be in, for the list's filter.
var acmeOrderStates = []string{db.ACMEPending, db.ACMEReady, db.ACMEValid, db.ACMEInvalid}

// acmeAccountRow is an account in a list and on its page.
type acmeAccountRow struct {
	*db.ACMEAccount
	Name string // its first contact, else the start of its ID
}

// KeyType names the kind of the account's key.
func (r acmeAccountRow) KeyType() string {
	k, err := acme.ParseJWK([]byte(r.JWK))
	if err != nil {
		return ""
	}
	return k.Type()
}

// acmeOrderRow is an order in a list and on its page.
type acmeOrderRow struct {
	*db.ACMEOrder
	Name    string // its first name, with the number of others
	Account string
	Open    bool // it can be rejected

	CA, Lifetime string // what its profile promised, on its page

	Renewable bool          // its certificate is live and valid
	Renewal   *acme.Renewal // when that should be renewed, on its page
	// The orders before and after it, by what their clients told, on its page.
	Replaced, ReplacedBy *db.ACMEOrder
}

// acmeChallengeRow is a challenge with what its check looks for.
type acmeChallengeRow struct {
	*db.ACMEChallenge
	Where, Expected string
	Latest          bool // older tries are not kept any more
}

type acmeAuthorizationRow struct {
	*db.ACMEAuthorization
	State      string // Status, or expired for a proof whose time is up
	Open       bool   // it can be deactivated
	Challenges []acmeChallengeRow
}

func acmeAccountName(contacts []string, uuid string) string {
	if len(contacts) > 0 {
		return strings.TrimPrefix(contacts[0], "mailto:")
	}
	return uuid[:min(8, len(uuid))]
}

func acmeOrderRowOf(o *db.ACMEOrder) acmeOrderRow {
	r := acmeOrderRow{ACMEOrder: o, Account: acmeAccountName(o.Contacts, o.AccountUUID),
		Open:      o.Status == db.ACMEPending || o.Status == db.ACMEReady,
		Renewable: o.Status == db.ACMEValid && o.CertID != 0 && !o.CertTrashed && o.CertExpires.After(time.Now())}
	if len(o.Names) > 0 {
		r.Name = o.Names[0].Value
	}
	if n := len(o.Names) - 1; n > 0 {
		r.Name += " +" + strconv.Itoa(n)
	}
	return r
}

// acmeAuthorizationRows adds to each challenge where its check looks and for
// what, given the thumbprint of the account's key and the CA's names in DNS.
func acmeAuthorizationRows(l []*db.ACMEAuthorization, thumbprint string, names []string) []acmeAuthorizationRow {
	var out []acmeAuthorizationRow
	for _, z := range l {
		row := acmeAuthorizationRow{ACMEAuthorization: z, State: z.Status}
		for _, c := range z.Challenges {
			host, expected := z.Name.Value, ""
			if thumbprint != "" {
				expected = acme.KeyAuthorization(c.Token, thumbprint)
			}
			if a, err := netip.ParseAddr(host); err == nil && a.Is6() {
				host = "[" + host + "]"
			}
			where := ""
			switch c.Type {
			case acme.HTTP01:
				where = "http://" + host + "/.well-known/acme-challenge/" + c.Token
			case acme.DNS01:
				where = "_acme-challenge." + host + " TXT"
				if thumbprint != "" {
					expected = acme.DNSValue(c.Token, thumbprint)
				}
			case acme.TLSALPN01:
				where = host + ":443 acme-tls/1"
			case acme.DNSPersist01:
				p := acme.Persist{Name: z.Name, Wildcard: z.Wildcard, Ancestor: c.Ancestor, AccountURL: c.AccountURL, Thumbprint: thumbprint, Issuers: names}
				where, expected = p.RecordName()+" TXT", ""
				if thumbprint != "" && c.AccountURL != "" {
					_, expected, _ = p.Record(time.Time{})
				}
			}
			row.Challenges = append(row.Challenges, acmeChallengeRow{c, where, expected, len(c.Tries) >= db.MaxACMETries})
		}
		out = append(out, row)
	}
	return out
}

// acmeHandler wraps the handlers of these pages: it finds the ACME
// connector the address names.
func (s *Server) acmeHandler(fn func(w http.ResponseWriter, r *http.Request, c *db.Connector)) http.HandlerFunc {
	return s.requireServer(s.requireDB(func(w http.ResponseWriter, r *http.Request) {
		snap, err := dbSession(r).Handle.Snapshot(r.Context())
		if err != nil {
			s.fail(w, r, err)
			return
		}
		c := connectorID(r, snap)
		if c == nil || c.Type != db.ConnectorACME {
			http.NotFound(w, r)
			return
		}
		fn(w, r, c)
	}))
}

func (s *Server) acmeRoutes(m *http.ServeMux) {
	const base = " /db/{name}/connectors/{id}/"
	m.HandleFunc("GET"+base+"accounts", s.acmeHandler(s.acmeAccounts))
	m.HandleFunc("GET"+base+"accounts/{uuid}", s.acmeHandler(s.acmeAccount))
	m.HandleFunc("GET"+base+"accounts/{uuid}/menu", s.acmeHandler(s.acmeAccount))
	m.HandleFunc("POST"+base+"accounts/{uuid}/{action}", s.acmeHandler(s.acmeAccountAction))
	m.HandleFunc("POST"+base+"accounts/{uuid}/authorizations/{authz}/deactivate", s.acmeHandler(s.acmeProofDeactivate))
	m.HandleFunc("GET"+base+"orders", s.acmeHandler(s.acmeOrders))
	m.HandleFunc("GET"+base+"orders/{uuid}", s.acmeHandler(s.acmeOrder))
	m.HandleFunc("GET"+base+"orders/{uuid}/menu", s.acmeHandler(s.acmeOrder))
	m.HandleFunc("POST"+base+"orders/{uuid}/{action}", s.acmeHandler(s.acmeOrderAction))
	m.HandleFunc("POST"+base+"renew", s.acmeHandler(s.acmeRenew))
	m.HandleFunc("GET"+base+"eab", s.acmeHandler(func(w http.ResponseWriter, r *http.Request, c *db.Connector) {
		s.renderEAB(w, r, http.StatusOK, c, nil, "", "")
	}))
	m.HandleFunc("POST"+base+"eab", s.acmeHandler(s.acmeEABCreate))
	m.HandleFunc("POST"+base+"eab/{uuid}/delete", s.acmeHandler(s.acmeEABDelete))
}

// renderACME renders a page of connector c, with the notice or error the
// address names.
func (s *Server) renderACME(w http.ResponseWriter, r *http.Request, status int, name, title string, c *db.Connector, data map[string]any) {
	p := &page{Title: title, Tab: "connectors", Data: data}
	data["C"], data["HasProfiles"] = c, len(c.Profiles) > 1
	if data["Base"] = s.connectorPage(r, c); data["P"] == nil {
		data["P"] = ""
	}
	q := r.URL.Query()
	switch n := "acme.notice." + q.Get("notice"); n {
	case "acme.notice.disabled", "acme.notice.enabled", "acme.notice.deleted", "acme.notice.accepted", "acme.notice.rejected",
		"acme.notice.renew", "acme.notice.orderdeleted", "acme.notice.keydeleted", "acme.notice.proofdeactivated":
		p.Notice = n
	case "acme.notice.revoked":
		p.Notice, p.NoticeArg = n, q.Get("n")
	}
	if q.Get("error") == "acme.error.state" {
		p.Error = "acme.error.state"
	}
	s.render(w, r, status, name, p)
}

// rowMenu tells a request for a row's menu from one for the row's page and
// adds what the menu needs.
func rowMenu(r *http.Request, data map[string]any) bool {
	data["Dialog"] = r.URL.Query().Get("dialog")
	if !strings.HasSuffix(r.URL.Path, "/menu") {
		return false
	}
	data["P"], data["ListBack"] = rowPrefix, rowBack(r.URL.Query().Get("back"), dbSession(r).DBName)
	return true
}

func (s *Server) acmeAccounts(w http.ResponseWriter, r *http.Request, c *db.Connector) {
	l, err := dbSession(r).Handle.DB.ACME().Accounts(r.Context(), c.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rows := make([]acmeAccountRow, len(l))
	for i, a := range l {
		rows[i] = acmeAccountRow{a, acmeAccountName(a.Contacts, a.UUID)}
	}
	s.renderACME(w, r, http.StatusOK, "acmeaccounts", "acme.accounts.title", c, map[string]any{"Rows": rows})
}

// acmeAccount shows an account, or the menu of its row.
func (s *Server) acmeAccount(w http.ResponseWriter, r *http.Request, c *db.Connector) {
	q := dbSession(r).Handle.DB.ACME()
	a, err := q.Account(r.Context(), c.ID, r.PathValue("uuid"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if a == nil {
		http.NotFound(w, r)
		return
	}
	data := map[string]any{"A": acmeAccountRow{a, acmeAccountName(a.Contacts, a.UUID)}}
	if rowMenu(r, data) {
		s.renderACME(w, r, http.StatusOK, "acmeaccountrowmenu", "acme.account.title", c, data)
		return
	}
	const recent = 20
	l, err := q.Orders(r.Context(), db.ACMEOrderFilter{ConnectorID: c.ID, AccountID: a.ID, Limit: recent})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var orders []acmeOrderRow
	for _, o := range l {
		orders = append(orders, acmeOrderRowOf(o))
	}
	data["Orders"], data["More"] = orders, a.Orders > recent
	const proofs = 50
	zs, err := q.PreAuthorizations(r.Context(), a.ID, proofs+1)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if len(zs) > proofs {
		zs, data["MoreProofs"] = zs[:proofs], proofs
	}
	cfg, _ := acme.Parse([]byte(c.Config))
	rows, now := acmeAuthorizationRows(zs, a.Thumbprint, cfg.Names), time.Now()
	for i := range rows {
		z := &rows[i]
		if z.Expired(now) {
			z.State = db.ACMEExpired
		}
		z.Open = z.State == db.ACMEPending || z.State == db.ACMEValid
	}
	data["Proofs"] = rows
	if slices.Contains(cfg.Challenges, acme.DNSPersist01) && a.Status == db.ACMEValid {
		data["Persist"] = s.persistRecord(r, c, cfg, a)
	}
	s.renderACME(w, r, http.StatusOK, "acmeaccount", "acme.account.title", c, data)
}

// persistForm makes the DNS record of dns-persist-01 for an account: what was
// typed, and the record or what is wrong.
type persistForm struct {
	Name, Until       string
	Wildcard          bool
	URL               string // the account's address, which the record is bound to
	Host, Value, Line string // the record, once there is a name
	Error             string // a message key
}

func (s *Server) persistRecord(r *http.Request, c *db.Connector, cfg acme.Config, a *db.ACMEAccount) *persistForm {
	q := r.URL.Query()
	f := &persistForm{Name: strings.TrimSpace(q.Get("record")), Until: q.Get("until"), Wildcard: q.Get("wildcard") != "",
		URL: s.acme.BaseURL(r) + acmeserver.PathPrefix + c.Label + "/acct/" + a.UUID}
	if f.Name == "" {
		return f
	}
	n, wildcard, ok := acme.PersistName(f.Name)
	if !ok {
		f.Error = "acme.persist.error.name"
		return f
	}
	f.Wildcard = (f.Wildcard || wildcard) && n.Type == "dns"
	var until time.Time
	if f.Until != "" {
		day, err := time.Parse(time.DateOnly, f.Until)
		// To the end of that day.
		if until = day.Add(24*time.Hour - time.Second); err != nil || !until.After(time.Now()) {
			f.Error = "acme.persist.error.until"
			return f
		}
	}
	var err error
	if f.Host, f.Value, err = (acme.Persist{Name: n, Wildcard: f.Wildcard, AccountURL: f.URL, Thumbprint: a.Thumbprint,
		Issuers: cfg.Names}).Record(until); err != nil {
		f.Error = "acme.persist.error.ca"
		return f
	}
	f.Line = acme.ZoneLine(f.Host, f.Value)
	return f
}

// acmeDone returns from an action to the table whose row menu started it,
// else to page.
func (s *Server) acmeDone(w http.ResponseWriter, r *http.Request, page string, err error, notice string, args ...string) {
	q := url.Values{"notice": {notice}}
	if len(args) > 0 {
		q.Set("n", args[0])
	}
	if errors.Is(err, store.ErrACMEState) {
		q = url.Values{"error": {"acme.error.state"}}
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.afterRow(w, r, 0, q.Encode()) {
		s.redirect(w, r, page+"?"+q.Encode())
	}
}

func (s *Server) acmeAccountAction(w http.ResponseWriter, r *http.Request, c *db.Connector) {
	ds, ctx := dbSession(r), r.Context()
	a, err := ds.Handle.DB.ACME().Account(ctx, c.ID, r.PathValue("uuid"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if a == nil {
		http.NotFound(w, r)
		return
	}
	list := s.connectorPage(r, c) + "/accounts"
	action := r.PathValue("action")
	switch action {
	case "disable":
		err = ds.Handle.DisableACMEAccount(ctx, c, a)
		s.acmeDone(w, r, list+"/"+a.UUID, err, "disabled")
	case "enable":
		err = ds.Handle.EnableACMEAccount(ctx, c, a)
		s.acmeDone(w, r, list+"/"+a.UUID, err, "enabled")
	case "delete":
		var n int
		if n, err = ds.Handle.DeleteACMEAccount(ctx, c, a, r.PostFormValue("revoke") != ""); n > 0 {
			s.acmeDone(w, r, list, err, "revoked", strconv.Itoa(n))
		} else {
			s.acmeDone(w, r, list, err, "deleted")
		}
	default:
		http.NotFound(w, r)
		return
	}
	if err == nil {
		s.log.Info("ACME account changed", "db", ds.DBName, "label", c.Label, "account", a.UUID, "action", action)
	}
}

// acmeProofDeactivate ends what an account proved, or is proving, in
// advance.
func (s *Server) acmeProofDeactivate(w http.ResponseWriter, r *http.Request, c *db.Connector) {
	ds, ctx := dbSession(r), r.Context()
	q := ds.Handle.DB.ACME()
	a, err := q.Account(ctx, c.ID, r.PathValue("uuid"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	z, err := q.Authorization(ctx, c.ID, r.PathValue("authz"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if a == nil || z == nil || z.AccountID != a.ID || !z.Advance() {
		http.NotFound(w, r)
		return
	}
	err = ds.Handle.RevokeACMEProof(ctx, c, a, z)
	s.acmeDone(w, r, s.connectorPage(r, c)+"/accounts/"+a.UUID, err, "proofdeactivated")
	if err == nil {
		s.log.Info("ACME authorization deactivated", "db", ds.DBName, "label", c.Label, "account", a.UUID, "name", z.Name.Value)
	}
}

func (s *Server) acmeOrders(w http.ResponseWriter, r *http.Request, c *db.Connector) {
	acmeDB, ctx, q := dbSession(r).Handle.DB.ACME(), r.Context(), r.URL.Query()
	f := db.ACMEOrderFilter{ConnectorID: c.ID, Limit: acmePageSize + 1}
	f.Before, _ = strconv.ParseInt(q.Get("before"), 10, 64)
	if slices.Contains(acmeOrderStates, q.Get("status")) {
		f.Status = q.Get("status")
	}
	data := map[string]any{"Status": f.Status, "States": acmeOrderStates, "Before": f.Before}
	link := url.Values{}
	if id := q.Get("account"); id != "" {
		a, err := acmeDB.Account(ctx, c.ID, id)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if a == nil {
			http.NotFound(w, r)
			return
		}
		f.AccountID = a.ID
		data["Account"] = acmeAccountRow{a, acmeAccountName(a.Contacts, a.UUID)}
		link.Set("account", a.UUID)
	}
	l, err := acmeDB.Orders(ctx, f)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// The addresses of the filters and of the next page.
	filters := map[string]string{}
	for _, st := range append([]string{""}, acmeOrderStates...) {
		v := url.Values{}
		for k, x := range link {
			v[k] = x
		}
		if st != "" {
			v.Set("status", st)
		}
		filters[st] = "?" + v.Encode()
	}
	data["Filters"] = filters
	if len(l) > acmePageSize {
		l = l[:acmePageSize]
		if f.Status != "" {
			link.Set("status", f.Status)
		}
		link.Set("before", strconv.FormatInt(l[len(l)-1].ID, 10))
		data["Next"] = "?" + link.Encode()
	}
	rows := make([]acmeOrderRow, len(l))
	for i, o := range l {
		rows[i] = acmeOrderRowOf(o)
	}
	data["Rows"] = rows
	s.renderACME(w, r, http.StatusOK, "acmeorders", "acme.orders.title", c, data)
}

// acmeOrder shows an order with its authorizations, or the menu of its row.
func (s *Server) acmeOrder(w http.ResponseWriter, r *http.Request, c *db.Connector) {
	q := dbSession(r).Handle.DB.ACME()
	o, err := q.Order(r.Context(), c.ID, r.PathValue("uuid"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if o == nil {
		http.NotFound(w, r)
		return
	}
	data := map[string]any{"O": acmeOrderRowOf(o)}
	if rowMenu(r, data) {
		s.renderACME(w, r, http.StatusOK, "acmeorderrowmenu", "acme.order.title", c, data)
		return
	}
	thumbprint := ""
	a, err := q.Account(r.Context(), c.ID, o.AccountUUID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if a != nil {
		thumbprint = a.Thumbprint
	}
	cfg, _ := acme.Parse([]byte(c.Config))
	data["Authorizations"] = acmeAuthorizationRows(o.Authorizations, thumbprint, cfg.Names)
	row := acmeOrderRowOf(o)
	snap, err := dbSession(r).Handle.Snapshot(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := acmeRenewals(r.Context(), q, snap, c, &row); err != nil {
		s.fail(w, r, err)
		return
	}
	if row.Open {
		t := s.printer(r).T
		if row.CA, row.Lifetime = t("connector.ca.none"), lifetimeText(t, o.Validity); certByID(snap, o.CAID) != nil {
			row.CA = certByID(snap, o.CAID).Name
		}
	}
	data["O"] = row
	s.renderACME(w, r, http.StatusOK, "acmeorder", "acme.order.title", c, data)
}

// acmeRenewals adds to an order when its certificate should be renewed, and
// the orders whose certificates it replaces and is replaced by.
func acmeRenewals(ctx context.Context, q db.ACME, snap *db.Snapshot, c *db.Connector, row *acmeOrderRow) error {
	if row.Replaces != "" {
		if old, err := acme.FindCert(snap, c.ID, row.Replaces); err == nil && old != nil {
			if row.Replaced, err = q.OrderByCert(ctx, c.ID, old.ID); err != nil {
				return err
			}
		}
	}
	crt := certByID(snap, row.CertID)
	if !row.Renewable || crt == nil {
		return nil
	}
	now := time.Now()
	if id := acme.CertID(crt.DER); id != "" {
		by, err := q.ReplacedBy(ctx, c.ID, id, now)
		if err != nil {
			return err
		}
		if row.ReplacedBy = by; by == nil || by.Status != db.ACMEValid {
			v := acme.RenewalOf(snap, c, crt, row.ACMEOrder, now)
			row.Renewal = &v
		}
	}
	return nil
}

// acmeRenew asks clients to renew the certificates of a connector, or of one
// of its profiles, early.
func (s *Server) acmeRenew(w http.ResponseWriter, r *http.Request, c *db.Connector) {
	ds := dbSession(r)
	name := r.PostFormValue("profile")
	var p *db.ACMEProfile
	if name != "" {
		if p = c.ProfileOf(name, true); p == nil {
			http.NotFound(w, r)
			return
		}
	}
	n, err := ds.Handle.RequestACMERenewal(r.Context(), c, p, nil)
	s.acmeDone(w, r, s.connectorPage(r, c), err, "renew", strconv.Itoa(n))
	if err == nil {
		s.log.Info("ACME renewal requested", "db", ds.DBName, "label", c.Label, "profile", name, "certificates", n)
	}
}

func (s *Server) acmeOrderAction(w http.ResponseWriter, r *http.Request, c *db.Connector) {
	ds, ctx := dbSession(r), r.Context()
	o, err := ds.Handle.DB.ACME().Order(ctx, c.ID, r.PathValue("uuid"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if o == nil {
		http.NotFound(w, r)
		return
	}
	list := s.connectorPage(r, c) + "/orders"
	action := r.PathValue("action")
	switch action {
	case "accept":
		err = ds.Handle.AcceptACMEOrder(ctx, c, o)
		s.acmeDone(w, r, list+"/"+o.UUID, err, "accepted")
	case "reject":
		err = ds.Handle.RejectACMEOrder(ctx, c, o)
		s.acmeDone(w, r, list+"/"+o.UUID, err, "rejected")
	case "renew":
		if err = store.ErrACMEState; acmeOrderRowOf(o).Renewable {
			_, err = ds.Handle.RequestACMERenewal(ctx, c, nil, o)
		}
		s.acmeDone(w, r, list+"/"+o.UUID, err, "renew")
	case "delete":
		err = ds.Handle.DeleteACMEOrder(ctx, c, o)
		s.acmeDone(w, r, list, err, "orderdeleted")
	default:
		http.NotFound(w, r)
		return
	}
	if err == nil {
		s.log.Info("ACME order changed", "db", ds.DBName, "label", c.Label, "order", o.UUID, "names", store.ACMENames(o.Names), "action", action)
	}
}

// renderEAB shows a connector's binding keys; created and secret are a new
// key, shown this once.
func (s *Server) renderEAB(w http.ResponseWriter, r *http.Request, status int, c *db.Connector, created *db.ACMEEABKey, secret, errKey string) {
	l, err := dbSession(r).Handle.DB.ACME().EABKeys(r.Context(), c.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	cfg, _ := acme.Parse([]byte(c.Config))
	s.renderACME(w, r, status, "acmeeab", "acme.eab.title", c, map[string]any{"Rows": l, "Created": created, "Secret": secret,
		"Required": cfg.EAB, "FormError": errKey, "URL": s.acme.BaseURL(r) + acmeserver.PathPrefix + c.Label + "/directory"})
}

func (s *Server) acmeEABCreate(w http.ResponseWriter, r *http.Request, c *db.Connector) {
	ds := dbSession(r)
	name := strings.TrimSpace(r.PostFormValue("keyname"))
	if name == "" || len(name) > 200 {
		s.renderEAB(w, r, http.StatusBadRequest, c, nil, "", "acme.error.keyname")
		return
	}
	k, secret, err := ds.Handle.CreateEABKey(r.Context(), c, name, ds.Keyring())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.log.Info("ACME binding key created", "db", ds.DBName, "label", c.Label, "key", k.UUID)
	s.renderEAB(w, r, http.StatusOK, c, k, base64.RawURLEncoding.EncodeToString(secret), "")
}

func (s *Server) acmeEABDelete(w http.ResponseWriter, r *http.Request, c *db.Connector) {
	ds := dbSession(r)
	k, err := ds.Handle.DB.ACME().EABKey(r.Context(), c.ID, r.PathValue("uuid"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if k == nil {
		http.NotFound(w, r)
		return
	}
	err = ds.Handle.DeleteEABKey(r.Context(), c, k)
	s.acmeDone(w, r, s.connectorPage(r, c)+"/eab", err, "keydeleted")
}
