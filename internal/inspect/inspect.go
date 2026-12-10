// Package inspect relates the objects found in uploaded files to each
// other: keys to certificates and requests, certificates to their issuers,
// CRLs to their CA, and the contents of one container. Related objects
// form a group, shown as a stack in the inspector.
package inspect

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"slices"
	"strings"

	"github.com/mailsvb/openkca/internal/codec"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
)

// Kinds of items.
const (
	KindCert     = "cert"
	KindKey      = "key"
	KindRequest  = "req"
	KindCRL      = "crl"
	KindTemplate = "tmpl"
	KindParams   = "params"
)

// Item is one object found in an uploaded file.
type Item struct {
	ID       string
	Seq      int    // upload order
	FileID   string // the uploaded file it came from
	FileName string
	Kind     string
	Obj      codec.Object // not for params
	Params   codec.Params // params only
	// Container is the PKCS#12 or PKCS#7 the object came from, nil if none.
	Container *codec.Container

	SPKI []byte // keys, certificates and requests
	Cert *x509.Certificate
	Req  *x509.CertificateRequest
	CRL  *x509.RevocationList
}

// NewID returns a random item or file ID.
func NewID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// FromObject makes an item of an object found by codec.Probe in res.
func FromObject(o codec.Object, res *codec.ProbeResult, fileID, fileName string, seq int) *Item {
	it := &Item{ID: NewID(), Seq: seq, FileID: fileID, FileName: fileName, Obj: o}
	if c := o.Source.Container; c > 0 && c <= len(res.Containers) {
		it.Container = &res.Containers[c-1]
	}
	switch o.Type {
	case db.TypeCert:
		it.Kind = KindCert
		if c, err := pki.ParseCertificate(o.DER); err == nil {
			it.Cert, it.SPKI = c, c.RawSubjectPublicKeyInfo
		}
	case db.TypeRequest:
		it.Kind = KindRequest
		if r, err := pki.ParseCertificateRequest(o.DER); err == nil {
			it.Req, it.SPKI = r, r.RawSubjectPublicKeyInfo
		}
	case db.TypeCRL:
		it.Kind = KindCRL
		if l, err := x509.ParseRevocationList(o.DER); err == nil {
			it.CRL = l
		}
	case db.TypeKey:
		it.Kind, it.SPKI = KindKey, o.DER
	default:
		it.Kind = KindTemplate
	}
	return it
}

// FromParams makes an item of DH or EC parameters.
func FromParams(p codec.Params, fileID, fileName string, seq int) *Item {
	return &Item{ID: NewID(), Seq: seq, FileID: fileID, FileName: fileName, Kind: KindParams, Params: p}
}

// Private reports whether the item holds a private key.
func (it *Item) Private() bool { return it.Kind == KindKey && it.Obj.Private != nil }

// Wipe clears the private key material of the item.
func (it *Item) Wipe() {
	if it.Obj.Private != nil {
		if bytes.Equal(it.Obj.Source.Raw, it.Obj.Private) {
			it.Obj.Source.Raw = nil
		}
		clear(it.Obj.Private)
		it.Obj.Private = nil
	}
	if it.Kind == KindKey {
		clear(it.Obj.Source.Raw) // a private key as stored, possibly decrypted
		it.Obj.Source.Raw = nil
	}
}

// Relation kinds, seen from the item they are listed for.
const (
	RelKeyFor      = "keyfor"      // this key belongs to the certificate or request
	RelHasKey      = "haskey"      // the key of this certificate or request
	RelSameKey     = "samekey"     // another key (private or public) with the same public key
	RelSameReq     = "samereq"     // a certificate and request for the same key
	RelIssuedBy    = "issuedby"    // this certificate or CRL was signed by the other
	RelIssued      = "issued"      // this certificate signed the other
	RelMaybeBy     = "maybeby"     // the key identifiers match, but the signature could not be checked
	RelMaybeIssued = "maybeissued" // the reverse of RelMaybeBy
	RelSame        = "same"        // the same certificate, request or CRL
)

// Relation links an item to another.
type Relation struct {
	Kind  string
	Other *Item
}

// Group is a set of related items in display order: the end-entity
// certificate first, then its key and requests, the certificates above it
// up to the root, then CRLs and the rest.
type Group struct {
	Items     []*Item
	Relations map[string][]Relation // by item ID
}

// Key identifies the group by its items, for remembering the top card.
func (g *Group) Key() string {
	ids := make([]string, len(g.Items))
	for i, it := range g.Items {
		ids[i] = it.ID
	}
	slices.Sort(ids)
	sum := sha256.Sum256([]byte(strings.Join(ids, ",")))
	return hex.EncodeToString(sum[:8])
}

type edge struct {
	from, to int
	fwd, rev string // the relation for from and for to
}

// Build groups the items.
func Build(items []*Item) []*Group {
	var edges []edge
	issuer := map[int][]int{} // certificate → its issuers
	for i, a := range items {
		for j := i + 1; j < len(items); j++ {
			b := items[j]
			edges = append(edges, relate(i, a, j, b)...)
		}
	}
	for _, e := range edges {
		if e.fwd == RelIssuedBy && items[e.from].Kind == KindCert && items[e.to].Kind == KindCert {
			issuer[e.from] = append(issuer[e.from], e.to)
		}
	}
	// connected components
	parent := make([]int, len(items))
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	union := func(a, b int) { parent[find(a)] = find(b) }
	for _, e := range edges {
		union(e.from, e.to)
	}
	for i, a := range items {
		for j := i + 1; j < len(items); j++ {
			b := items[j]
			if a.FileID == b.FileID && (a.Container != nil && a.Container == b.Container ||
				a.Obj.Source.Encoding == "OpenPGP" && b.Obj.Source.Encoding == "OpenPGP") {
				union(i, j)
			}
		}
	}
	// height of a certificate: the longest chain of certificates it issued
	children := map[int][]int{}
	for c, ps := range issuer {
		for _, p := range ps {
			children[p] = append(children[p], c)
		}
	}
	height := map[int]int{}
	var h func(int, map[int]bool) int
	h = func(i int, seen map[int]bool) int {
		if v, ok := height[i]; ok {
			return v
		}
		seen[i] = true
		best := 0
		for _, c := range children[i] {
			if !seen[c] {
				best = max(best, 1+h(c, seen))
			}
		}
		delete(seen, i)
		height[i] = best
		return best
	}
	rank := func(i int) int {
		it := items[i]
		sameKey := func() (int, bool) { // the lowest certificate for the same key
			best, ok := 0, false
			for j, c := range items {
				if c.Kind == KindCert && len(it.SPKI) > 0 && bytes.Equal(c.SPKI, it.SPKI) {
					if v := 10 * h(j, map[int]bool{}); !ok || v < best {
						best, ok = v, true
					}
				}
			}
			return best, ok
		}
		switch it.Kind {
		case KindCert:
			return 10 * h(i, map[int]bool{})
		case KindKey:
			if v, ok := sameKey(); ok {
				return v + 1
			}
			return 2
		case KindRequest:
			if v, ok := sameKey(); ok {
				return v + 2
			}
			return 3
		case KindCRL:
			return 1_000_000
		}
		return 2_000_000
	}
	byRoot := map[int]*Group{}
	var groups []*Group
	ranks := make([]int, len(items))
	for i := range items {
		ranks[i] = rank(i)
		r := find(i)
		g := byRoot[r]
		if g == nil {
			g = &Group{Relations: map[string][]Relation{}}
			byRoot[r] = g
			groups = append(groups, g)
		}
		g.Items = append(g.Items, items[i])
	}
	pos := map[*Item]int{}
	for i, it := range items {
		pos[it] = i
	}
	for _, g := range groups {
		slices.SortStableFunc(g.Items, func(a, b *Item) int {
			return cmp.Or(cmp.Compare(ranks[pos[a]], ranks[pos[b]]), cmp.Compare(a.Seq, b.Seq))
		})
	}
	for _, e := range edges {
		a, b := items[e.from], items[e.to]
		g := byRoot[find(e.from)]
		g.Relations[a.ID] = append(g.Relations[a.ID], Relation{e.fwd, b})
		g.Relations[b.ID] = append(g.Relations[b.ID], Relation{e.rev, a})
	}
	// groups in the order of their first upload
	first := func(g *Group) int {
		m := g.Items[0].Seq
		for _, it := range g.Items {
			m = min(m, it.Seq)
		}
		return m
	}
	slices.SortStableFunc(groups, func(a, b *Group) int { return cmp.Compare(first(a), first(b)) })
	return groups
}

// relate finds the relations between two items, in both directions.
func relate(i int, a *Item, j int, b *Item) []edge {
	var out []edge
	add := func(from, to int, fwd, rev string) { out = append(out, edge{from, to, fwd, rev}) }
	if len(a.Obj.DER) > 0 && a.Kind != KindKey && a.Kind == b.Kind && bytes.Equal(a.Obj.DER, b.Obj.DER) {
		add(i, j, RelSame, RelSame)
		return out
	}
	// the same public key
	if len(a.SPKI) > 0 && bytes.Equal(a.SPKI, b.SPKI) {
		switch {
		case a.Kind == KindKey && b.Kind == KindKey:
			add(i, j, RelSameKey, RelSameKey)
		case a.Kind == KindKey:
			add(i, j, RelKeyFor, RelHasKey)
		case b.Kind == KindKey:
			add(j, i, RelKeyFor, RelHasKey)
		case a.Kind != b.Kind:
			add(i, j, RelSameReq, RelSameReq)
		}
	}
	// certificate and issuer, CRL and CA
	signs := func(ca *Item, x *Item) string {
		if ca.Cert == nil || ca.Kind != KindCert {
			return ""
		}
		var raw, der []byte
		switch {
		case x.Cert != nil && x.Kind == KindCert:
			if selfSigned(x.Cert) && bytes.Equal(x.Cert.Raw, ca.Cert.Raw) {
				return ""
			}
			raw, der = x.Cert.RawIssuer, x.Cert.Raw
		case x.CRL != nil:
			raw, der = x.CRL.RawIssuer, x.CRL.Raw
		default:
			return ""
		}
		if !bytes.Equal(raw, ca.Cert.RawSubject) {
			return ""
		}
		if pki.CheckSignatureOf(der, ca.Cert.RawSubjectPublicKeyInfo) == nil {
			return RelIssuedBy
		}
		// the signature cannot be checked: the key identifiers decide
		var aki []byte
		if x.Cert != nil {
			aki = x.Cert.AuthorityKeyId
		} else {
			aki = x.CRL.AuthorityKeyId
		}
		if len(aki) > 0 && bytes.Equal(aki, ca.Cert.SubjectKeyId) {
			if _, err := pki.ParsePublicKey(ca.Cert.RawSubjectPublicKeyInfo); err != nil {
				return RelMaybeBy
			}
		}
		return ""
	}
	reverse := map[string]string{RelIssuedBy: RelIssued, RelMaybeBy: RelMaybeIssued}
	if r := signs(b, a); r != "" {
		add(i, j, r, reverse[r])
	}
	if r := signs(a, b); r != "" {
		add(j, i, r, reverse[r])
	}
	return out
}

func selfSigned(c *x509.Certificate) bool {
	return bytes.Equal(c.RawIssuer, c.RawSubject) && pki.CheckCertSignature(c, c) == nil
}
