package web

import (
	"slices"
	"time"

	"github.com/mailsvb/openkca/internal/db"
)

// certTree is the nested list of certificates: each below its issuer, on
// the top level those that are self-signed or whose issuer is not in the
// database. It makes the rows of one level at a time, so that a long list
// costs only what it shows. For one request only, like its index.
type certTree struct {
	ix    *index
	hide  bool // leave out expired and revoked certificates
	now   time.Time
	first map[int64]bool // in a circle of issuers, the one on the top level
	lists map[int64][]*db.Cert
}

func newCertTree(ix *index, hideUnusable bool, now time.Time) *certTree {
	t := &certTree{ix: ix, hide: hideUnusable, now: now, first: map[int64]bool{}, lists: map[int64][]*db.Cert{}}
	// CAs that certified each other are below none that is self-signed: such
	// a circle begins with its oldest certificate.
	done := map[int64]bool{}
	for id := range ix.children {
		var path []int64
		for c := ix.certs[id]; c != nil && !done[c.ID]; c = ix.certs[c.IssuerID] {
			done[c.ID] = true
			path = append(path, c.ID)
			if i := slices.Index(path, c.IssuerID); i >= 0 && c.IssuerID != c.ID {
				t.first[slices.Min(path[i:])] = true
			}
		}
	}
	return t
}

// top reports whether a certificate is below no other.
func (t *certTree) top(c *db.Cert) bool {
	return c.IssuerID == 0 || c.IssuerID == c.ID || t.ix.certs[c.IssuerID] == nil || t.first[c.ID]
}

func (t *certTree) status(c *db.Cert) certStatus { return statusOf(c, t.ix.revs, t.ix.snap, t.now) }

func (t *certTree) hidden(c *db.Cert) bool { return t.hide && t.status(c).Unusable }

// below lists the certificates one level below the one with the ID, or the
// top level for 0. What a hidden certificate issued moves up to its place.
func (t *certTree) below(id int64) []*db.Cert {
	if id != 0 && !t.hide && len(t.first) == 0 {
		return t.ix.children[id]
	}
	if l, ok := t.lists[id]; ok {
		return l
	}
	var out []*db.Cert
	var add func(c *db.Cert)
	issued := func(id int64) {
		for _, c := range t.ix.children[id] {
			if !t.first[c.ID] {
				add(c)
			}
		}
	}
	add = func(c *db.Cert) {
		if t.hidden(c) {
			issued(c.ID)
		} else {
			out = append(out, c)
		}
	}
	if id != 0 {
		issued(id)
	} else {
		for _, c := range t.ix.snap.Certs {
			if t.top(c) {
				add(c)
			}
		}
	}
	t.lists[id] = out
	return out
}

// makeRow makes the row of a certificate directly below parent (nil at the
// top level); last says that no other follows it there.
func (t *certTree) makeRow(c *db.Cert, parent *Row, last bool) Row {
	st := t.status(c)
	row := Row{ID: c.ID, Tree: true, HasChildren: len(t.below(c.ID)) > 0, Unusable: st.Unusable, cert: c, status: st}
	if parent != nil {
		row.ParentID, row.Guides = parent.ID, guidesBelow(parent, last)
	}
	return row
}

// guidesBelow returns the guides of a row directly below parent.
func guidesBelow(parent *Row, last bool) []string {
	if parent == nil {
		return nil
	}
	g := slices.Clone(parent.Guides)
	if n := len(g); n > 0 {
		if g[n-1] == "g-end" {
			g[n-1] = "g-blank"
		} else {
			g[n-1] = "g-pipe"
		}
	}
	if last {
		return append(g, "g-end")
	}
	return append(g, "g-tee")
}

// row returns the row of a listed certificate, nil if there is none.
func (t *certTree) row(id int64) *Row {
	c := t.ix.certs[id]
	if c == nil || t.hidden(c) {
		return nil
	}
	var parent *Row
	var above int64
	for up := c; !t.top(up); {
		up = t.ix.certs[up.IssuerID]
		if !t.hidden(up) {
			above, parent = up.ID, t.row(up.ID)
			break
		}
	}
	l := t.below(above)
	row := t.makeRow(c, parent, len(l) > 0 && l[len(l)-1] == c)
	return &row
}

// all returns the rows of the whole tree, each issuer's followed by those
// of what it issued.
func (t *certTree) all() []Row {
	var out []Row
	var add func(parent *Row, id int64)
	add = func(parent *Row, id int64) {
		l := t.below(id)
		for i, c := range l {
			row := t.makeRow(c, parent, i == len(l)-1)
			out = append(out, row)
			add(&row, c.ID)
		}
	}
	add(nil, 0)
	return out
}

// part returns the next part of the level below parent (0 = the top level).
// An issuer in it is followed by the row that loads what it issued.
func (t *certTree) part(parent, after int64, link func(parent, after int64) string) []Row {
	var up *Row
	if parent != 0 {
		if up = t.row(parent); up == nil {
			return nil
		}
	}
	l := t.below(parent)
	from, to := nextPart(len(l), func(i int) int64 { return l[i].ID }, after)
	var out []Row
	for i := from; i < to; i++ {
		row := t.makeRow(l[i], up, i == len(l)-1)
		out = append(out, row)
		if row.HasChildren {
			out = append(out, Row{ParentID: row.ID, More: &moreRow{Parent: row.ID, Total: len(t.below(row.ID)),
				Guides: guidesBelow(&row, true), URL: link(row.ID, 0)}})
		}
	}
	if to < len(l) {
		out = append(out, Row{ParentID: parent, More: &moreRow{Parent: parent, Shown: to, Total: len(l),
			Guides: guidesBelow(up, true), URL: link(parent, l[to-1].ID)}})
	}
	return out
}
