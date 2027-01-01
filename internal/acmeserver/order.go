package acmeserver

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mailsvb/openkca/internal/acme"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/issuance"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/store"
)

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// openStatus is the status a client sees: an object whose time is up is
// closed even before the clean-up has got to it.
func openStatus(status, closed string, expires, now time.Time) string {
	if (status == db.ACMEPending || status == db.ACMEReady) && !expires.After(now) {
		return closed
	}
	return status
}

// writeOrder answers with an order object (RFC 8555, 7.1.3).
func (q *request) writeOrder(status int, o *db.ACMEOrder) error {
	v := map[string]any{
		"status":      openStatus(o.Status, db.ACMEInvalid, o.Expires, q.h.now()),
		"expires":     stamp(o.Expires),
		"identifiers": o.Names,
		"finalize":    q.url("order", o.UUID, "finalize"),
	}
	authz := []string{}
	for _, z := range o.Authorizations {
		authz = append(authz, q.url("authz", z.UUID))
	}
	v["authorizations"] = authz
	if o.Error != nil {
		v["error"] = o.Error
	}
	if q.hasProfiles() && o.Profile != "" {
		v["profile"] = o.Profile
	}
	if o.Replaces != "" {
		v["replaces"] = o.Replaces
	}
	if o.Status == db.ACMEValid {
		v["certificate"] = q.url("cert", o.UUID)
	}
	q.w.Header().Set("Location", q.url("order", o.UUID))
	return q.reply(status, v)
}

// token is a challenge's random value (RFC 8555, 8.1).
func token() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// checkName normalizes a name of an order and checks it against the
// connector's rules.
func (q *request) checkName(n db.ACMEName) (db.ACMEName, *problem) {
	refuse := func(typ, format string, a ...any) (db.ACMEName, *problem) {
		p := fail(http.StatusForbidden, typ, format, a...)
		if typ != "rejectedIdentifier" {
			p.Status = http.StatusBadRequest
		}
		p.Identifier = &n
		return n, p
	}
	var norm, reason string
	switch n.Type {
	case "dns":
		if _, err := netip.ParseAddr(strings.Trim(n.Value, "[]")); err == nil {
			return refuse("malformed", "%q is an IP address, not a DNS name", n.Value)
		}
		norm, reason = q.cfg.SAN.CheckDNS(n.Value)
	case "ip":
		norm, reason = q.cfg.SAN.CheckIP(n.Value)
	default:
		return refuse("unsupportedIdentifier", "names of the type %q are not supported", n.Type)
	}
	if reason != "" {
		return refuse("rejectedIdentifier", "%s", reason)
	}
	if !acme.BindingAllows(q.account.EABNames, db.ACMEName{Type: n.Type, Value: norm}) {
		return refuse("rejectedIdentifier", "the binding key of the account does not allow %q", n.Value)
	}
	if len(q.cfg.Offered(n.Type, strings.HasPrefix(norm, "*."))) == 0 {
		return refuse("rejectedIdentifier", "this server has no way to verify %q: the challenge type it needs is not enabled", n.Value)
	}
	return db.ACMEName{Type: n.Type, Value: norm}, nil
}

// authorization is a new one for a name checkName has allowed.
func (q *request) authorization(n db.ACMEName) *db.ACMEAuthorization {
	z := &db.ACMEAuthorization{AccountID: q.account.ID, Name: n}
	z.Name.Value, z.Wildcard = strings.CutPrefix(n.Value, "*.")
	for _, t := range q.cfg.Offered(n.Type, z.Wildcard) {
		c := &db.ACMEChallenge{Type: t}
		if t != acme.DNSPersist01 {
			c.Token = token()
		}
		z.Challenges = append(z.Challenges, c)
	}
	return z
}

// openLimit answers a client that has too much to complete.
func openLimit() error { return rateLimited("the account has too many open orders", time.Hour) }

// newAuthz lets a client prove a name before it orders a certificate (RFC
// 8555, 7.4.1). Every request starts a new authorization.
func (q *request) newAuthz(string, string) error {
	var m struct {
		Identifier db.ACMEName `json:"identifier"`
	}
	if ro, err := q.payload(&m); err != nil {
		return err
	} else if ro || m.Identifier == (db.ACMEName{}) {
		return malformed("the authorization has no identifier")
	}
	if strings.HasPrefix(m.Identifier.Value, "*.") {
		return malformed("wildcard names cannot be proven in advance: order a certificate with the name")
	}
	n, p := q.checkName(m.Identifier)
	if p != nil {
		return p
	}
	z := q.authorization(n)
	z.Expires = q.h.now().Add(time.Duration(q.cfg.ProofHours) * time.Hour)
	err := q.room()
	if err != nil {
		return err
	}
	if until := q.persisted([]*db.ACMEAuthorization{z}); !until.IsZero() && until.Before(z.Expires) {
		z.Expires = until
	}
	err = q.store.CreateACMEAuthorization(q.Context(), z, q.cfg.MaxOrders)
	if errors.Is(err, store.ErrACMEOrders) {
		return openLimit()
	}
	if err != nil {
		return err
	}
	q.w.Header().Set("Location", q.url("authz", z.UUID))
	return q.writeAuthorization(http.StatusCreated, z)
}

// minProof is how long a proof must still be valid for a new order, so that
// the client has the time to complete it.
const minProof = 10 * time.Minute

// proof picks the proof for a name of an order: one by a challenge that is
// still offered.
func (q *request) proof(proofs []*db.ACMEAuthorization, n db.ACMEName) *db.ACMEAuthorization {
	offered := q.cfg.Offered(n.Type, false)
	i := slices.IndexFunc(proofs, func(z *db.ACMEAuthorization) bool { return z.Name == n && slices.Contains(offered, z.Method) })
	if i < 0 {
		return nil
	}
	return proofs[i]
}

// newOrder starts an order (RFC 8555, 7.4). The connector's rules for names
// apply here already, so that a client does not prove names in vain. Names
// the account has proven in advance need no other proof; the order ends
// with the first of those proofs. The order keeps the CA and lifetime of
// its profile, whatever becomes of that.
func (q *request) newOrder(string, string) error {
	var m struct {
		Identifiers []db.ACMEName `json:"identifiers"`
		NotBefore   string        `json:"notBefore"`
		NotAfter    string        `json:"notAfter"`
		Profile     string        `json:"profile"`
		Replaces    string        `json:"replaces"`
	}
	if ro, err := q.payload(&m); err != nil {
		return err
	} else if ro || len(m.Identifiers) == 0 {
		return malformed("the order has no identifiers")
	}
	if m.NotBefore != "" || m.NotAfter != "" {
		return malformed("this server decides the validity of its certificates: leave out notBefore and notAfter")
	}
	if limit := q.cfg.SAN.Max; limit > 0 && len(m.Identifiers) > limit {
		return malformed("the order has %d identifiers, at most %d are allowed", len(m.Identifiers), limit)
	}
	profile, err := q.profile(m.Profile)
	if err != nil {
		return err
	}
	o := &db.ACMEOrder{ConnectorID: q.c.ID, AccountID: q.account.ID, Profile: profile.Name, CAID: profile.CAID, Validity: profile.Validity,
		Asked: q.hasProfiles() && (m.Profile != "" || profile.Name != q.c.DefaultProfile().Name), Replaces: m.Replaces, Expires: q.h.now().Add(time.Duration(q.cfg.OrderHours) * time.Hour)}
	proofs, err := q.acme().Proofs(q.Context(), q.account.ID, q.h.now().Add(minProof))
	if err != nil {
		return err
	}
	var refused []*problem
	for _, n := range m.Identifiers {
		n, p := q.checkName(n)
		if p != nil {
			refused = append(refused, p)
			continue
		}
		if slices.Contains(o.Names, n) {
			continue
		}
		o.Names = append(o.Names, n)
		z := q.proof(proofs, n)
		if z == nil {
			z = q.authorization(n)
		} else if z.Expires.Before(o.Expires) {
			o.Expires = z.Expires
		}
		o.Authorizations = append(o.Authorizations, z)
	}
	switch len(refused) {
	case 0:
	case 1:
		return refused[0]
	default:
		p := fail(http.StatusForbidden, "rejectedIdentifier", "%d of the names are refused", len(refused))
		p.Subproblems = refused
		return p
	}
	if o.Replaces != "" {
		if err := q.checkReplaces(o); err != nil {
			return err
		}
	}
	if err := q.room(); err != nil {
		return err
	}
	if until := q.persisted(o.Authorizations); !until.IsZero() && until.Before(o.Expires) {
		o.Expires = until
	}
	err = q.store.CreateACMEOrder(q.Context(), o, q.cfg.MaxOrders)
	if errors.Is(err, store.ErrACMEReplaced) {
		return fail(http.StatusConflict, "alreadyReplaced", "another order replaces the certificate %q already", o.Replaces)
	}
	if errors.Is(err, store.ErrACMEOrders) {
		return openLimit()
	}
	if err != nil {
		return stateProblem(err)
	}
	return q.writeOrder(http.StatusCreated, o)
}

// ownAuthorization is ownOrder for authorizations.
func (q *request) ownAuthorization(z *db.ACMEAuthorization, err error) (*db.ACMEAuthorization, error) {
	if err != nil {
		return nil, err
	}
	if z == nil || z.AccountID != q.account.ID {
		return nil, notFound()
	}
	return z, nil
}

// ownOrder loads an order of the signer; other accounts' orders do not
// exist for it.
func (q *request) ownOrder(o *db.ACMEOrder, err error) (*db.ACMEOrder, error) {
	if err != nil {
		return nil, err
	}
	if o == nil || o.AccountID != q.account.ID {
		return nil, notFound()
	}
	return o, nil
}

func (q *request) serveOrder(id, sub string) error {
	if sub != "" && sub != "finalize" {
		return notFound()
	}
	o, err := q.ownOrder(q.acme().Order(q.Context(), q.c.ID, id))
	if err != nil {
		return err
	}
	if sub == "finalize" {
		return q.finalize(o)
	}
	return q.writeOrder(http.StatusOK, o)
}

// csrNames lists the names a CSR asks for, its SANs and its CN, in the form
// of an order's, and returns its public key.
func csrNames(der []byte) (names []db.ACMEName, spki []byte, err error) {
	bad := func(format string, a ...any) ([]db.ACMEName, []byte, error) {
		return nil, nil, fail(http.StatusBadRequest, "badCSR", format, a...)
	}
	r, err := pki.ParseCertificateRequest(der)
	if err != nil {
		return bad("the CSR cannot be read: %v", err)
	}
	add := func(typ, value string) {
		if n := (db.ACMEName{Type: typ, Value: value}); !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	addHost := func(v string) { add("dns", strings.ToLower(strings.TrimSuffix(v, "."))) }
	spec, rest := pki.SpecFromExtensions(r.Extensions)
	for _, e := range rest {
		if e.Id.String() == "2.5.29.17" {
			return bad("the CSR has alternative names that are not supported")
		}
	}
	for _, s := range strings.Split(spec.SubAltName, ",") {
		typ, v, _ := strings.Cut(strings.TrimSpace(s), ":")
		switch typ {
		case "":
		case "DNS":
			addHost(v)
		case "IP":
			a, err := netip.ParseAddr(v)
			if err != nil {
				return bad("%q is not an IP address", v)
			}
			add("ip", a.Unmap().String())
		default:
			return bad("the CSR has a name of the type %s, which the order cannot contain", typ)
		}
	}
	for _, a := range pki.NameAttrs(r.RawSubject) {
		if a.Name != "CN" || a.Value == "" {
			continue
		}
		if ip, err := netip.ParseAddr(a.Value); err == nil {
			add("ip", ip.Unmap().String())
		} else {
			addHost(a.Value)
		}
	}
	return names, r.RawSubjectPublicKeyInfo, nil
}

// finalize issues the certificate for a ready order (RFC 8555, 7.4). The
// CSR must be for exactly the names of the order; what else the
// certificate says is up to the connector's rules.
func (q *request) finalize(o *db.ACMEOrder) error {
	var m struct {
		CSR string `json:"csr"`
	}
	if ro, err := q.payload(&m); err != nil {
		return err
	} else if ro {
		return malformed("the payload has no CSR")
	}
	csr, err := base64.RawURLEncoding.DecodeString(m.CSR)
	if err != nil || len(csr) == 0 {
		return malformed("the CSR is not base64url without padding")
	}
	names, spki, err := csrNames(csr)
	if err != nil {
		return err
	}
	ctx := q.Context()
	notReady := fail(http.StatusForbidden, "orderNotReady", "the order is %s", openStatus(o.Status, db.ACMEInvalid, o.Expires, q.h.now()))
	if o.Status == db.ACMEValid {
		// The client did not get the answer to its first request.
		if c := q.cert(o.CertID); c != nil {
			if x, err := pki.ParseCertificate(c.DER); err == nil && bytes.Equal(x.RawSubjectPublicKeyInfo, spki) {
				return q.writeOrder(http.StatusOK, o)
			}
		}
		return notReady
	}
	if o.Status != db.ACMEReady || !o.Expires.After(q.h.now()) {
		return notReady
	}
	badCSR := func(format string, a ...any) error { return fail(http.StatusBadRequest, "badCSR", format, a...) }
	for _, n := range o.Names {
		if !slices.Contains(names, n) {
			return badCSR("the CSR does not contain %s of the order", n.Value)
		}
	}
	if len(names) != len(o.Names) {
		return badCSR("the CSR contains names the order does not")
	}
	if bytes.Equal(spki, q.key.SPKI()) {
		return badCSR("the certificate's key must not be the account's key")
	}
	var blocked *store.BlockedKeyError
	if err := q.store.RefuseBlocked(ctx, spki); errors.As(err, &blocked) {
		return badCSR("%v", err)
	} else if err != nil {
		return err
	}
	if !q.usable(o.CAID) {
		if q.hasProfiles() {
			return invalidProfile("the CA of the profile %q cannot issue certificates any more", o.Profile)
		}
		return unavailable()
	}
	ca := q.cert(o.CAID)
	kr := q.bg.Keyring()
	if ca == nil || kr == nil {
		return unavailable()
	}
	caCert, err := pki.ParseCertificate(ca.DER)
	if err != nil {
		return err
	}
	sans := make([]string, len(o.Names))
	for i, n := range o.Names {
		sans[i] = strings.ToUpper(n.Type) + ":" + n.Value
	}
	d, violations := issuance.EvaluateNames(q.cfg.For(o.Validity), caCert, csr, sans, q.h.now())
	if len(violations) > 0 {
		reasons := make([]string, len(violations))
		for i, v := range violations {
			reasons[i] = v.Reason
		}
		return badCSR("%s", strings.Join(reasons, "; "))
	}
	if err := q.checkCAA(o); err != nil {
		return err
	}
	_, _, err = q.store.IssueCSR(ctx, store.CSRIssue{Name: o.Names[0].Value, Comment: "ACME: " + q.c.Name, CSR: csr,
		Subject: d.Subject, Ext: d.Ext, SignerID: ca.ID, NotBefore: d.NotBefore, NotAfter: d.NotAfter, Hash: d.Hash,
		ConnectorID: q.c.ID, Action: "acme.issue", Detail: "connector " + q.c.Label + ", profile " + o.Profile + ", account " + q.account.UUID + ", order " + o.UUID,
		Stored: store.FinishACMEOrder(o)}, kr)
	if errors.Is(err, store.ErrACMEState) {
		return fail(http.StatusForbidden, "orderNotReady", "the order was completed or closed meanwhile")
	}
	if err != nil {
		return err
	}
	q.h.opt.Log.Info("ACME certificate issued", "db", q.bg.Name, "label", q.c.Label, "names", store.ACMENames(o.Names), "profile", o.Profile,
		"account", q.account.UUID, "client", q.h.opt.ClientIP(q.Request))
	if o, err = q.acme().OrderByID(ctx, o.ID); err != nil {
		return err
	}
	if o == nil {
		return notFound()
	}
	return q.writeOrder(http.StatusOK, o)
}

// cert returns a certificate outside the trash, nil without one.
func (q *request) cert(id int64) *db.Cert {
	if id == 0 {
		return nil
	}
	for _, c := range q.snap.Certs {
		if c.ID == id {
			return c
		}
	}
	return nil
}

// serveCert answers with the certificate of an order and its chain, as PEM
// (RFC 8555, 7.4.2).
func (q *request) serveCert(id, sub string) error {
	if sub != "" {
		return notFound()
	}
	o, err := q.ownOrder(q.acme().Order(q.Context(), q.c.ID, id))
	if err != nil {
		return err
	}
	c := q.cert(o.CertID)
	if c == nil {
		return notFound()
	}
	var b bytes.Buffer
	for _, der := range append([][]byte{c.DER}, issuers(store.CAChain(q.snap, c.IssuerID))...) {
		pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	q.w.Header().Set("Content-Type", "application/pem-certificate-chain")
	q.w.Write(b.Bytes())
	return nil
}

// issuers leaves the root out of a CA's chain, which clients must have
// anyway. A root that issues itself stays: certbot and others refuse a
// chain of one certificate.
func issuers(chain [][]byte) [][]byte {
	if n := len(chain); n > 1 {
		if c, err := pki.ParseCertificate(chain[n-1]); err == nil && bytes.Equal(c.RawIssuer, c.RawSubject) {
			return chain[:n-1]
		}
	}
	return chain
}

// challenge is a challenge object (RFC 8555, 7.1.5).
func (q *request) challenge(c *db.ACMEChallenge) map[string]any {
	v := map[string]any{"type": c.Type, "url": q.url("chall", c.UUID), "status": c.Status}
	if c.Type == acme.DNSPersist01 {
		v["issuerDomainNames"] = append([]string{}, q.cfg.Names...)
	} else {
		v["token"] = c.Token
	}
	if !c.Validated.IsZero() {
		v["validated"] = stamp(c.Validated)
	}
	if c.Error != nil {
		v["error"] = c.Error
	}
	return v
}

// serveAuthorization reads or deactivates an authorization (RFC 8555,
// 7.1.4, 7.5 and 7.5.2).
func (q *request) serveAuthorization(id, sub string) error {
	if sub != "" {
		return notFound()
	}
	ctx := q.Context()
	z, err := q.ownAuthorization(q.acme().Authorization(ctx, q.c.ID, id))
	if err != nil {
		return err
	}
	var m struct {
		Status string `json:"status"`
	}
	ro, err := q.payload(&m)
	if err != nil {
		return err
	}
	if !ro {
		if m.Status != db.ACMEDeactivated {
			return malformed("the status can only be changed to \"deactivated\"")
		}
		if err := q.store.DeactivateACMEAuthorization(ctx, z); err != nil && !errors.Is(err, store.ErrACMEState) {
			return err
		}
		if z, err = q.ownAuthorization(q.acme().Authorization(ctx, q.c.ID, id)); err != nil {
			return err
		}
	}
	return q.writeAuthorization(http.StatusOK, z)
}

// writeAuthorization answers with an authorization object.
func (q *request) writeAuthorization(status int, z *db.ACMEAuthorization) error {
	state := openStatus(z.Status, db.ACMEExpired, z.Expires, q.h.now())
	if z.Expired(q.h.now()) {
		state = db.ACMEExpired
	}
	v := map[string]any{"identifier": z.Name, "status": state, "expires": stamp(z.Expires)}
	if z.Wildcard {
		v["wildcard"] = true
	}
	challenges := []any{}
	for _, c := range z.Challenges {
		// Once the authorization is decided, only what decided it matters.
		if z.Status == db.ACMEPending || c.Status == db.ACMEValid || c.Status == db.ACMEInvalid || z.Method == db.ACMEManual {
			challenges = append(challenges, q.challenge(c))
		}
		q.retryAfter(c)
	}
	v["challenges"] = challenges
	return q.reply(status, v)
}

// retryAfter tells the client when to look at a challenge again that is
// being checked: less often between two rounds of tries.
func (q *request) retryAfter(c *db.ACMEChallenge) {
	if c.Status == db.ACMEProcessing {
		s := int(c.NextTry.Sub(q.h.now()) / time.Second)
		q.w.Header().Set("Retry-After", strconv.Itoa(min(max(s, 2), 10)))
	}
}

// serveChallenge reads a challenge, or has it checked: the client says it
// is ready with an empty object (RFC 8555, 7.5.1), for dns-persist-01 also
// with the domain whose record to use. Between two rounds of
// tries this begins the next one at once (8.2).
func (q *request) serveChallenge(id, sub string) error {
	if sub != "" {
		return notFound()
	}
	ctx := q.Context()
	load := func() (*db.ACMEAuthorization, *db.ACMEChallenge, error) {
		z, err := q.ownAuthorization(q.acme().AuthorizationByChallenge(ctx, q.c.ID, id))
		if err != nil {
			return nil, nil, err
		}
		return z, z.Challenges[slices.IndexFunc(z.Challenges, func(c *db.ACMEChallenge) bool { return c.UUID == id })], nil
	}
	z, c, err := load()
	if err != nil {
		return err
	}
	var m struct {
		Ancestor *string `json:"ancestorDomain"`
	}
	ro, err := q.payload(&m)
	if err != nil {
		return err
	}
	if !ro {
		if err := q.answerPersist(z, c, m.Ancestor); err != nil {
			return err
		}
	}
	if !ro && (c.Status == db.ACMEPending || c.Status == db.ACMEProcessing) {
		started, err := q.store.StartACMEChallenge(ctx, c.ID)
		if err != nil {
			return err
		}
		if started {
			q.h.wakeUp()
		}
		if z, c, err = load(); err != nil {
			return err
		}
	}
	q.w.Header().Add("Link", `<`+q.url("authz", z.UUID)+`>;rel="up"`)
	q.retryAfter(c)
	return q.reply(http.StatusOK, q.challenge(c))
}

// revocable are the reasons a client may give: none that only a CA can
// know (RFC 5280, 5.3.1).
var revocable = []int{0, 1, 3, 4, 5}

// revokeCert revokes a certificate of this connector (RFC 8555, 7.6): for
// the account that got it, an account that has proven all its names, or
// whoever has its key.
func (q *request) revokeCert(string, string) error {
	var m struct {
		Certificate string `json:"certificate"`
		Reason      int    `json:"reason"`
	}
	if ro, err := q.payload(&m); err != nil {
		return err
	} else if ro {
		return malformed("the payload has no certificate")
	}
	der, err := base64.RawURLEncoding.DecodeString(m.Certificate)
	if err != nil || len(der) == 0 {
		return malformed("the certificate is not base64url without padding")
	}
	if !slices.Contains(revocable, m.Reason) {
		return fail(http.StatusBadRequest, "badRevocationReason", "the reason %d is not allowed", m.Reason)
	}
	i := slices.IndexFunc(q.snap.Certs, func(c *db.Cert) bool { return c.ConnectorID == q.c.ID && bytes.Equal(c.DER, der) })
	if i < 0 {
		return fail(http.StatusNotFound, "malformed", "this server did not issue the certificate")
	}
	c := q.snap.Certs[i]
	by, err := q.mayRevoke(c)
	if err != nil {
		return err
	}
	if by == "" {
		return unauthorized("the certificate belongs to another account")
	}
	if slices.ContainsFunc(q.snap.Revocations, func(r *db.Revocation) bool { return r.CAID == c.IssuerID && r.Serial == c.Serial }) {
		return fail(http.StatusBadRequest, "alreadyRevoked", "the certificate is revoked already")
	}
	if err := q.store.Revoke(q.Context(), c.ID, store.Revocation{Reason: m.Reason, Action: "acme.revoke",
		Detail: "connector " + q.c.Label + ", by " + by}); err != nil {
		return err
	}
	q.h.opt.Log.Info("ACME certificate revoked", "db", q.bg.Name, "label", q.c.Label, "serial", c.Serial, "by", by,
		"client", q.h.opt.ClientIP(q.Request))
	q.w.WriteHeader(http.StatusOK)
	return nil
}

// mayRevoke says on whose authority the signer may revoke a certificate,
// "" when it may not.
func (q *request) mayRevoke(c *db.Cert) (by string, err error) {
	x, err := pki.ParseCertificate(c.DER)
	if err != nil {
		return "", err
	}
	if q.account == nil {
		if bytes.Equal(x.RawSubjectPublicKeyInfo, q.key.SPKI()) {
			return "its key", nil
		}
		return "", nil
	}
	ctx := q.Context()
	by = "account " + q.account.UUID
	o, err := q.acme().OrderByCert(ctx, q.c.ID, c.ID)
	if err != nil {
		return "", err
	}
	if o != nil && o.AccountID == q.account.ID {
		return by, nil
	}
	proven, err := q.acme().ProvenNames(ctx, q.account.ID, q.h.now())
	if err != nil {
		return "", err
	}
	var names []db.ACMEName
	for _, n := range x.DNSNames {
		names = append(names, db.ACMEName{Type: "dns", Value: strings.ToLower(n)})
	}
	for _, ip := range x.IPAddresses {
		a, _ := netip.AddrFromSlice(ip)
		names = append(names, db.ACMEName{Type: "ip", Value: a.Unmap().String()})
	}
	for _, n := range names {
		if !slices.Contains(proven, n) {
			return "", nil
		}
	}
	if len(names) == 0 || len(names) != len(x.DNSNames)+len(x.IPAddresses) || len(x.EmailAddresses)+len(x.URIs) > 0 {
		return "", nil
	}
	return by, nil
}
