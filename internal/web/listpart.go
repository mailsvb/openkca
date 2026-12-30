package web

import (
	"net/url"
	"slices"
	"strconv"
)

// A list of more than listWhole rows is sent in parts: at first the top
// level, and listPart rows more each time the row below them asks for it.
// What a CA issued stays out until the CA is opened (certTree).
const (
	listWhole = 500
	listPart  = 200
)

// moreRow is the row that stands for the rest of a long list. Without
// JavaScript its link opens a page with the next part.
type moreRow struct {
	Parent int64    // the row they are nested under, 0 at the top level
	Shown  int      // how many of its rows are listed so far
	Total  int      // how many there are
	Guides []string // as Row.Guides
	URL    string
}

// nextPart returns the bounds of the next part of n rows, which begins
// after the row with the ID after (0 = at the start). If that one is gone
// by now, it begins at the first row that is newer.
func nextPart(n int, id func(i int) int64, after int64) (from, to int) {
	if after != 0 {
		from = n
		for i := range n {
			if id(i) == after {
				from = i + 1
				break
			}
			if from == n && id(i) > after {
				from = i
			}
		}
	}
	return from, min(from+listPart, n)
}

// partOf returns the next part of a list without nested rows; link returns
// the address of a part.
func partOf(rows []Row, after int64, link func(parent, after int64) string) []Row {
	from, to := nextPart(len(rows), func(i int) int64 { return rows[i].ID }, after)
	out := slices.Clone(rows[from:to])
	if to < len(rows) {
		out = append(out, Row{More: &moreRow{Shown: to, Total: len(rows), URL: link(0, rows[to-1].ID)}})
	}
	return out
}

// partURL returns the address of a part of the list at base, with the
// search and the view options in q.
func partURL(base string, q url.Values, parent, after int64) string {
	v := listView(q)
	v.Set("parent", strconv.FormatInt(parent, 10))
	if after != 0 {
		v.Set("after", strconv.FormatInt(after, 10))
	}
	return base + "?" + v.Encode()
}

// listView returns the parameters that choose what a list shows.
func listView(q url.Values) url.Values {
	v := url.Values{}
	for _, k := range []string{"f", "q", "view", "unusable", "legacy"} {
		if q.Has(k) {
			v.Set(k, q.Get(k))
		}
	}
	return v
}

// queryID returns an ID in the address, 0 without a valid one.
func queryID(q url.Values, key string) int64 {
	id, _ := strconv.ParseInt(q.Get(key), 10, 64)
	return id
}
