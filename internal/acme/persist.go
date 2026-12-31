package acme

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/mailsvb/openkca/internal/db"
)

// The dns-persist-01 challenge (draft-ietf-acme-dns-persist-04): a TXT record
// that stays, names the CA and is bound to the key and address of an
// account.

const (
	persistLabel   = "_validation-persist."
	persistIPLabel = "_ip-validation-persist."
	digestAlg      = "sha-256/"
	// anyDomain in place of the domain makes a digest that is good for all.
	anyDomain = "*"
)

// Persist is what a dns-persist-01 record has to prove.
type Persist struct {
	Name     db.ACMEName // without the "*." of a wildcard
	Wildcard bool
	// Ancestor is the domain above the name whose record the client wants to
	// use, "" for that of the name itself.
	Ancestor string
	// AccountURL and Thumbprint are the account's.
	AccountURL, Thumbprint string
	// Issuers are the names of this CA.
	Issuers []string
}

// domain is the one the record is about, and record where it is.
func (p Persist) domain() (domain, record string) {
	if a, err := netip.ParseAddr(p.Name.Value); p.Name.Type == "ip" && err == nil {
		d := reverseName(a)
		return d, persistIPLabel + d
	}
	d := p.Name.Value
	if p.Ancestor != "" {
		d = p.Ancestor
	}
	return d, persistLabel + d
}

// wide reports whether the record must be good for more than its domain.
func (p Persist) wide() bool { return p.Name.Type == "dns" && (p.Wildcard || p.Ancestor != "") }

// accountDigest binds a record to an account and a domain (4.1).
func accountDigest(domain, thumbprint, accountURL string) string {
	b := append([]byte{byte(len(domain))}, domain...)
	sum := sha256.Sum256(append(append(b, thumbprint...), accountURL...))
	return digestAlg + b64.EncodeToString(sum[:])
}

// CheckAncestor reports why a client cannot use the record of the domain
// ancestor for a name; the type is that of the ACME error.
func CheckAncestor(name db.ACMEName, ancestor string) (typ, why string) {
	switch {
	case name.Type != "dns":
		return "malformed", "an IP address has no ancestorDomain"
	case !validName(ancestor):
		return "malformed", "the ancestorDomain is not a domain name in lower case"
	case !strings.HasSuffix(name.Value, "."+ancestor):
		return "malformed", fmt.Sprintf("%s is not a domain above %s", ancestor, name.Value)
	}
	// A domain under which others register theirs. Those that are not on the
	// list, such as "lan", are the administrator's own, and so is home.arpa
	// (RFC 8375).
	if suffix, icann := publicsuffix.PublicSuffix(ancestor); suffix == ancestor && suffix != "home.arpa" && (icann || strings.Contains(suffix, ".")) {
		return "unauthorized", fmt.Sprintf("%s is a public suffix: its record cannot prove other names", ancestor)
	}
	return "", ""
}

// persistError is why a record that names this CA does not prove a name.
type persistError struct {
	why     string
	expired time.Time // that is the only reason
}

func (e *persistError) Error() string { return e.why }

// check reads a TXT record. ours is false when it is for another CA; until
// is when it ends, zero for never.
func (p Persist) check(value string, now time.Time) (until time.Time, ours bool, err error) {
	issuer, _, _ := strings.Cut(value, ";")
	if !slices.Contains(p.Issuers, strings.Trim(issuer, " \t")) {
		return time.Time{}, false, nil
	}
	bad := func(format string, a ...any) (time.Time, bool, error) {
		return time.Time{}, true, &persistError{why: fmt.Sprintf(format, a...)}
	}
	v, ok := parseIssue(value)
	if !ok {
		return bad("it is malformed")
	}
	one := map[string]string{}
	for _, tag := range []string{"accountdigest", "policy", "persistUntil"} {
		l := v.get(tag)
		if len(l) > 1 {
			return bad("%s is there twice", tag)
		}
		if len(l) == 1 {
			one[tag] = l[0]
		}
	}
	if len(v.get("accounturi")) > 0 {
		return bad("it has accounturi, from an older draft, instead of accountdigest")
	}
	if s, ok := one["persistUntil"]; ok {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || strings.ContainsFunc(s, func(r rune) bool { return r < '0' || r > '9' }) {
			return bad("persistUntil is not a number of seconds")
		}
		until = time.Unix(n, 0)
	}
	domain, _ := p.domain()
	switch d := one["accountdigest"]; {
	case d == "":
		return bad("it has no accountdigest")
	case !strings.HasPrefix(d, digestAlg):
		return bad("its accountdigest is not of the kind sha-256")
	case d != accountDigest(domain, p.Thumbprint, p.AccountURL) && d != accountDigest(anyDomain, p.Thumbprint, p.AccountURL):
		return bad("its accountdigest is for another account, key, address of this server or domain")
	case p.wide() && !strings.EqualFold(one["policy"], "wildcard"):
		return bad("it lacks policy=wildcard")
	case !until.IsZero() && now.After(until.Add(time.Second-1)):
		return time.Time{}, true, &persistError{why: "it ended on " + until.UTC().Format(time.DateTime) + " UTC", expired: until}
	}
	return until, true, nil
}

// CheckPersist looks for a record that proves p. until is when the record
// ends, zero for never.
func (k *Checker) CheckPersist(ctx context.Context, p Persist, now time.Time) (steps []string, until time.Time, err error) {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	r := &run{Checker: k}
	_, name := p.domain()
	found, answered := false, false
	var last *persistError
	ok := r.ask(ctx, func(ctx context.Context, s netip.AddrPort, res *net.Resolver) bool {
		txt, err := res.LookupTXT(ctx, name+".")
		if err != nil {
			r.step("%s: TXT %s: %s", serverName(s), name, dnsReason(err))
			answered = answered || notFound(err)
			return false
		}
		found = true
		others := 0
		for _, t := range txt {
			end, ours, err := p.check(t, now)
			if ours && err == nil {
				until = end
				r.step("%s: TXT %s has a record for this account", serverName(s), name)
				return true
			}
			if !ours {
				others++
				continue
			}
			errors.As(err, &last)
			r.step("%s: a TXT record at %s names this CA, but %v", serverName(s), name, err)
		}
		if others > 0 {
			r.step("%s: TXT %s has %d record(s) that do not name this CA", serverName(s), name, others)
		}
		return false
	})
	switch {
	case ok:
	case last != nil && !last.expired.IsZero():
		err = checkErr("incorrectResponse", "the TXT record at %s has ended (persistUntil)", name)
	case found:
		err = checkErr("incorrectResponse", "no TXT record at %s is for this CA and account", name)
	case !answered:
		err = checkErr("dns", "no DNS server answered for %s", name)
	default:
		err = checkErr("incorrectResponse", "there is no TXT record at %s", name)
	}
	return r.steps, until, err
}

// RecordName is where the record is.
func (p Persist) RecordName() string {
	_, name := p.domain()
	return name
}

// Record makes the record that proves p: its name and value. until ends it,
// zero for never.
func (p Persist) Record(until time.Time) (name, value string, err error) {
	if len(p.Issuers) == 0 {
		return "", "", errors.New("the connector has no name of this CA in DNS")
	}
	domain, name := p.domain()
	value = p.Issuers[0] + "; accountdigest=" + accountDigest(domain, p.Thumbprint, p.AccountURL)
	if p.wide() {
		value += "; policy=wildcard"
	}
	if !until.IsZero() {
		value += "; persistUntil=" + strconv.FormatInt(until.Unix(), 10)
	}
	return name, value, nil
}

// PersistName reads a name typed for a record: a host name, with "*." for
// wildcards, or an IP address.
func PersistName(s string) (n db.ACMEName, wildcard, ok bool) {
	s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	if a, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil && a.Zone() == "" {
		return db.ACMEName{Type: "ip", Value: a.Unmap().String()}, false, true
	}
	s, wildcard = strings.CutPrefix(s, "*.")
	return db.ACMEName{Type: "dns", Value: s}, wildcard, validName(s) && len(persistLabel+s) <= 253
}

// ZoneLine is a TXT record as a line of a zone file, its value in pieces of
// at most 255 bytes.
func ZoneLine(name, value string) string {
	line := name + ". IN TXT"
	for piece := range slices.Chunk([]byte(value), 255) {
		line += ` "` + string(piece) + `"`
	}
	return line
}
