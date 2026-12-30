package web

import (
	"context"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/mailsvb/openkca/internal/session"
	"github.com/mailsvb/openkca/internal/vault"
)

func TestNextPart(t *testing.T) {
	ids := []int64{3, 5, 9, 4} // the last one moved up from a hidden CA
	for _, c := range []struct {
		after    int64
		from, to int
	}{{0, 0, 4}, {3, 1, 4}, {4, 4, 4}, {6, 2, 4}, {99, 4, 4}} {
		if from, to := nextPart(len(ids), func(i int) int64 { return ids[i] }, c.after); from != c.from || to != c.to {
			t.Errorf("after %d: %d to %d, want %d to %d", c.after, from, to, c.from, c.to)
		}
	}
	if from, to := nextPart(listPart+1, func(i int) int64 { return int64(i + 1) }, 0); from != 0 || to != listPart {
		t.Errorf("%d to %d", from, to)
	}
}

// bigDB opens a database with a CA that issued n certificates.
func bigDB(t *testing.T, srv *Server, n int) (*session.Session, []int64) {
	t.Helper()
	if err := srv.store.Create(context.Background(), "big", []byte("password1"), vault.Default); err != nil {
		t.Fatal(err)
	}
	ds := openSession(t, srv, "big", nil)
	return ds, fillCerts(t, ds, n)
}

// TestListParts follows every row that loads more: together the parts have
// each certificate once, below its CA.
func TestListParts(t *testing.T) {
	_, srv := newTestServer(t)
	ds, ids := bigDB(t, srv, listWhole+50)
	part := func(address string) []Row {
		t.Helper()
		p, ok := srv.listData(httptest.NewRecorder(), getAs(ds, strings.TrimPrefix(address, dbPath("big"))), "certs", "", nil)
		if !ok {
			t.Fatal("no list")
		}
		return p.Data["Rows"].([]Row)
	}
	follow := func(address string) (parents map[int64]int64, guides []string, parts int) {
		t.Helper()
		parents = map[int64]int64{}
		for todo := []string{address}; len(todo) > 0; todo = todo[1:] {
			parts++
			rows := part(todo[0])
			if len(rows) > 2*listPart {
				t.Fatalf("%s: %d rows", todo[0], len(rows))
			}
			for _, r := range rows {
				if r.More != nil {
					todo = append(todo, r.More.URL)
					continue
				}
				if _, twice := parents[r.ID]; twice || r.Cells["name"] == "" || r.Cells["status"] == "" {
					t.Fatalf("%s: row %d twice or without cells", todo[0], r.ID)
				}
				parents[r.ID] = r.ParentID
				guides = append(guides, strings.Join(r.Guides, " "))
			}
		}
		return parents, guides, parts
	}

	tree := map[int64]int64{ids[0]: 0}
	flat := map[int64]int64{ids[0]: 0}
	for _, id := range ids[1:] {
		tree[id], flat[id] = ids[0], 0
	}
	got, guides, parts := follow("certs")
	if !maps.Equal(got, tree) || parts != 4 {
		t.Errorf("tree: %d certificates in %d parts, want %d in 4", len(got), parts, len(tree))
	}
	// The last line of the tree ends, all others go on to the next part.
	if n := len(guides); n < listPart || guides[n-1] != "g-end" || guides[n-2] != "g-tee" || guides[listPart] != "g-tee" {
		t.Errorf("guides %q … %q %q", guides[listPart], guides[n-2], guides[n-1])
	}
	if got, _, _ := follow("certs?f=1&view=plain"); !maps.Equal(got, flat) {
		t.Errorf("plain view: %d certificates", len(got))
	}
	// A search keeps its text from part to part.
	delete(flat, ids[0])
	if got, _, _ := follow("certs?q=.internal"); !maps.Equal(got, flat) {
		t.Errorf("search: %d certificates", len(got))
	}
	if got, _, parts := follow("certs?q=d77.internal"); len(got) != 1 || parts != 1 {
		t.Errorf("short search: %d certificates in %d parts", len(got), parts)
	}

	// The certificate a part begins after is gone by the time it is asked for.
	rows := part("certs?parent=" + itoa(int(ids[0])))
	more := rows[len(rows)-1].More
	if more == nil || more.Shown != listPart || more.Total != listWhole+50 {
		t.Fatalf("the rest: %+v", more)
	}
	if err := ds.Handle.Delete(context.Background(), ids[listPart]); err != nil {
		t.Fatal(err)
	}
	if next := part(more.URL); next[0].ID != ids[listPart+1] {
		t.Errorf("goes on at %d, want %d", next[0].ID, ids[listPart+1])
	}
}

// TestListPartPages checks the pages themselves, as a browser with and
// without JavaScript asks for them.
func TestListPartPages(t *testing.T) {
	ts, srv := newTestServer(t)
	ds, ids := bigDB(t, srv, listWhole+50)
	ds.Handle.Release()
	c := client(t, ts)
	csrf := login(t, ts, c)
	if r, err := c.PostForm(ts.URL+"/db/big/login", url.Values{"password": {"password1"}, "csrf": {csrf}}); err != nil || r.StatusCode != http.StatusSeeOther {
		t.Fatal("database login failed", err)
	}
	get := func(path string, background bool) string {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/db/big/"+path, nil)
		if background {
			req.Header.Set("HX-Request", "true")
		}
		r, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b := body(t, r)
		if r.StatusCode != http.StatusOK || strings.Contains(b, "[list.") {
			t.Fatalf("%s: %d, or an untranslated key", path, r.StatusCode)
		}
		return b
	}
	has := func(name, page string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(page, w) {
				t.Errorf("%s lacks %s", name, w)
			}
		}
	}
	ca, last := itoa(int(ids[0])), itoa(int(ids[listPart]))
	has("list", get("certs", false), `data-more="first" data-parent="`+ca+`" hidden`, `href="/db/big/certs?parent=`+ca+`"`, "0 of 550 shown")
	has("bar for the open CA", get("certs", false), `data-open-issuer role="region"`, `data-open-issuer-close`)
	if strings.Contains(get("keys", false), "data-open-issuer") {
		t.Error("the keys have a bar for an open CA")
	}
	p := get("certs?parent="+ca, true)
	has("part", p, `data-more="next"`, `after=`+last+`&amp;parent=`+ca, "200 of 550 shown")
	if strings.Contains(p, "<html") || strings.Count(p, `name="id"`) != listPart {
		t.Errorf("part: a page, or %d rows", strings.Count(p, `name="id"`))
	}
	has("part as a page", get("certs?parent="+ca+"&after="+last, false), "<html", "Issued by Bench Root", `href="/db/big/certs?"`, "400 of 550 shown")

	// The CA's own page
	p = get("item/"+ca, false)
	has("CA page", p, `id="issued"`, `href="/db/big/item/`+ca+`?issued=`+last+`#issued"`, "200 of 550 shown")
	p = get("item/"+ca+"?issued="+last, true)
	if strings.Contains(p, "<html") || strings.Count(p, "col-actions") != listPart || strings.Contains(p, "d199.internal") || !strings.Contains(p, "d200.internal") {
		t.Error("the wrong part of what the CA issued")
	}
	if p = get("item/"+ca+"?issued="+itoa(int(ids[listPart*2])), true); strings.Contains(p, "data-more") || !strings.Contains(p, "d549.internal") {
		t.Error("the last part does not end the table")
	}

	// Deleting without JavaScript asks for exactly what was selected, also
	// from a later part.
	sel := []string{last, itoa(int(ids[listWhole]))}
	r, err := c.PostForm(ts.URL+"/db/big/delete", url.Values{"csrf": {csrf}, "tab": {"certs"}, "id": sel})
	if err != nil {
		t.Fatal(err)
	}
	p = body(t, r)
	if strings.Count(p, `name="id"`) != 2 || slices.ContainsFunc(sel, func(id string) bool {
		return !strings.Contains(p, `value="`+id+`" form="selform" aria-label="Select" checked`)
	}) {
		t.Errorf("the dialog's page has %d rows, want the 2 selected", strings.Count(p, `name="id"`))
	}
}
