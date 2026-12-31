package acme

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/mailsvb/openkca/internal/db"
)

// maxCAALookups is how many domains of an order are looked up at a time.
const maxCAALookups = 8

// caaRecord is a CAA record (RFC 8659, 4.1).
type caaRecord struct {
	critical bool
	tag      string // lower-case
	value    string
}

func parseCAA(b []byte) (caaRecord, error) {
	if len(b) < 2 || b[1] == 0 || len(b) < 2+int(b[1]) {
		return caaRecord{}, errors.New("the CAA record is malformed")
	}
	n := 2 + int(b[1])
	return caaRecord{critical: b[0]&0x80 != 0, tag: strings.ToLower(string(b[2:n])), value: string(b[n:])}, nil
}

// issueValue is a parsed value of the form of CAA's issue property (RFC
// 8659, 4.2): the CA's name, "" for none, and parameters.
type issueValue struct {
	issuer string
	params []param
}

type param struct{ tag, value string }

// get returns the values of a parameter, whose name does not depend on the
// case.
func (v issueValue) get(tag string) (out []string) {
	for _, p := range v.params {
		if strings.EqualFold(p.tag, tag) {
			out = append(out, p.value)
		}
	}
	return out
}

// parseIssue reads such a value; ok is false when it breaks the grammar.
func parseIssue(s string) (v issueValue, ok bool) {
	const space = " \t"
	issuer, rest, more := strings.Cut(s, ";")
	if v.issuer = strings.Trim(issuer, space); v.issuer != "" && !validName(strings.ToLower(v.issuer)) {
		return v, false
	}
	if !more || strings.Trim(rest, space) == "" {
		return v, true
	}
	for p := range strings.SplitSeq(rest, ";") {
		tag, value, eq := strings.Cut(strings.Trim(p, space), "=")
		tag, value = strings.TrimRight(tag, space), strings.TrimLeft(value, space)
		if !eq || tag == "" || strings.ContainsFunc(tag, func(r rune) bool { return !alnum(r) && r != '-' }) ||
			strings.ContainsFunc(value, func(r rune) bool { return r < 0x21 || r > 0x7e }) {
			return v, false
		}
		v.params = append(v.params, param{tag, value})
	}
	return v, true
}

func alnum(r rune) bool { return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' }

// validName reports whether s is a host name of lower-case labels.
func validName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for l := range strings.SplitSeq(s, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' ||
			strings.ContainsFunc(l, func(r rune) bool { return !alnum(r) && r != '-' || r >= 'A' && r <= 'Z' }) {
			return false
		}
	}
	return true
}

// CAAName is a name of an order and how it was proven: by a challenge type,
// or db.ACMEManual.
type CAAName struct {
	Name   db.ACMEName
	Method string
}

// CheckCAA reports whether the domains of an order's names allow this CA to
// issue for them (RFC 8659), to the account with the address accountURL (RFC
// 8657). names are those of the CA. IP addresses have no such records. steps
// tells what was found, for the administrator.
func (k *Checker) CheckCAA(ctx context.Context, order []CAAName, names []string, accountURL string) (steps []string, err error) {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	c := &caaCheck{Checker: k, names: names, account: accountURL, known: map[string]*caaLookup{}, slots: make(chan struct{}, maxCAALookups)}
	type result struct {
		step string
		err  error
	}
	out := make([]result, len(order))
	var wg sync.WaitGroup
	for i, n := range order {
		if n.Name.Type != "dns" {
			continue
		}
		wg.Go(func() { out[i].step, out[i].err = c.name(ctx, n) })
	}
	wg.Wait()
	for _, r := range out {
		if r.step != "" {
			steps = append(steps, r.step)
		}
		if err == nil {
			err = r.err
		}
	}
	return steps, err
}

type caaCheck struct {
	*Checker
	names   []string
	account string
	slots   chan struct{}

	mu    sync.Mutex
	known map[string]*caaLookup // by domain: names of an order share parents
}

type caaLookup struct {
	once    sync.Once
	records []caaRecord
	server  string
	err     error
}

// lookup finds a domain's CAA records. The first DNS server that answers
// decides, also when it says that there are none.
func (c *caaCheck) lookup(ctx context.Context, domain string) *caaLookup {
	c.mu.Lock()
	l := c.known[domain]
	if l == nil {
		l = &caaLookup{}
		c.known[domain] = l
	}
	c.mu.Unlock()
	l.once.Do(func() {
		c.slots <- struct{}{}
		defer func() { <-c.slots }()
		l.err = errNoAnswer
		var reasons []string
		for _, s := range c.Servers {
			one, cancel := context.WithTimeout(ctx, dnsTimeout)
			l.records, l.err = lookupCAA(one, s, domain)
			cancel()
			if l.err == nil {
				l.server = serverName(s)
				return
			}
			reasons = append(reasons, serverName(s)+": "+caaReason(l.err))
			if ctx.Err() != nil {
				break
			}
		}
		l.server = strings.Join(reasons, "; ")
	})
	return l
}

func caaReason(err error) string {
	if errors.Is(err, errNoAnswer) {
		return err.Error()
	}
	return netReason(err).Error()
}

// name checks one name: the records of the closest domain that has any
// count (RFC 8659, 3).
func (c *caaCheck) name(ctx context.Context, n CAAName) (step string, err error) {
	host, wildcard := strings.CutPrefix(n.Name.Value, "*.")
	for domain := host; domain != ""; {
		l := c.lookup(ctx, domain)
		if l.err != nil {
			return fmt.Sprintf("%s: the CAA records of %s are unknown: %s", n.Name.Value, domain, l.server),
				checkErr("dns", "the CAA records of %s could not be looked up", domain)
		}
		if len(l.records) == 0 {
			_, domain, _ = strings.Cut(domain, ".")
			continue
		}
		if why := c.refused(l.records, wildcard, n.Method); why != "" {
			return fmt.Sprintf("%s: refused by the CAA records of %s (%s): %s", n.Name.Value, domain, l.server, why),
				checkErr("caa", "the CAA records of %s do not allow this certificate for %s: %s", domain, n.Name.Value, why)
		}
		return fmt.Sprintf("%s: allowed by the CAA records of %s (%s)", n.Name.Value, domain, l.server), nil
	}
	return fmt.Sprintf("%s: allowed, neither it nor a domain above it has CAA records", n.Name.Value), nil
}

// understood are the property tags a CA has to know when they are critical:
// those that say who may issue what.
var understood = []string{"issue", "issuewild", "iodef", "issuemail", "issuevmc", "contactemail", "contactphone"}

// refused says why a set of records does not allow the CA to issue, "" when
// it does.
func (c *caaCheck) refused(records []caaRecord, wildcard bool, method string) string {
	var issue, wild []caaRecord
	for _, r := range records {
		switch {
		case r.tag == "issue":
			issue = append(issue, r)
		case r.tag == "issuewild":
			wild = append(wild, r)
		case r.critical && !slices.Contains(understood, r.tag):
			return fmt.Sprintf("the property %q is critical and unknown", r.tag)
		}
	}
	if wildcard && len(wild) > 0 {
		issue = wild
	}
	if len(issue) == 0 {
		return ""
	}
	why := "they name other CAs, not " + strings.Join(c.names, " or ")
	for _, r := range issue {
		v, ok := parseIssue(r.value)
		if !ok || !slices.Contains(c.names, strings.ToLower(v.issuer)) {
			continue
		}
		uris, methods := v.get("accounturi"), v.get("validationmethods")
		switch {
		case len(uris) > 1 || len(methods) > 1:
			why = "a parameter is there twice"
		case len(uris) == 1 && uris[0] != c.account:
			why = "accounturi names another account"
		case len(methods) == 1 && !slices.Contains(strings.Split(methods[0], ","), method):
			why = fmt.Sprintf("validationmethods does not list %s", method)
		default:
			return ""
		}
	}
	return why
}

// CAARecord is the record that allows this CA to issue for a domain.
func (c Config) CAARecord(domain string) string {
	if len(c.Names) == 0 {
		return ""
	}
	return fmt.Sprintf("%s. IN CAA 0 issue %q", domain, c.Names[0])
}
