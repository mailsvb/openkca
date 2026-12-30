package web

import (
	"fmt"
	"maps"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/db"
)

// treeSnap returns a snapshot with certificates given as their ID, the
// issuer's, and whether they expired.
func treeSnap(certs ...[3]int64) *db.Snapshot {
	snap := &db.Snapshot{Settings: map[string]string{}}
	for _, c := range certs {
		crt := &db.Cert{Item: db.Item{ID: c[0], Name: fmt.Sprint(c[0])}, IssuerID: c[1], Serial: fmt.Sprint(c[0]),
			NotBefore: time.Now().AddDate(-1, 0, 0), NotAfter: time.Now().AddDate(1, 0, 0)}
		if c[2] != 0 {
			crt.NotAfter = time.Now().AddDate(0, -1, 0)
		}
		snap.Certs = append(snap.Certs, crt)
	}
	return snap
}

// drawTree writes rows as "parent>ID guides", with + for one that can be
// opened, without the rows that load more.
func drawTree(rows []Row) (out []string) {
	for _, r := range rows {
		if r.More == nil {
			plus := map[bool]string{true: "+"}[r.HasChildren]
			out = append(out, strings.TrimSpace(fmt.Sprintf("%d>%d%s %s", r.ParentID, r.ID, plus, strings.Join(r.Guides, " "))))
		}
	}
	return out
}

// TestCertTree checks where certificates are listed and the lines drawn to
// them: ├, └ and those passing through. Loading the tree level by level
// gives the same rows as making all of it.
func TestCertTree(t *testing.T) {
	for _, c := range []struct {
		name string
		hide bool
		snap *db.Snapshot
		want []string
	}{
		{"a root with a CA (two leaves) and a last leaf, then a second root", false,
			treeSnap([3]int64{1, 1}, [3]int64{2, 1}, [3]int64{3, 2}, [3]int64{4, 2}, [3]int64{5, 1}, [3]int64{6, 6}, [3]int64{7, 6}),
			[]string{"0>1+", "1>2+ g-tee", "2>3 g-pipe g-tee", "2>4 g-pipe g-end", "1>5 g-end", "0>6+", "6>7 g-end"}},
		{"below the last CA no line passes", false,
			treeSnap([3]int64{1, 1}, [3]int64{2, 1}, [3]int64{3, 2}, [3]int64{4, 3}),
			[]string{"0>1+", "1>2+ g-end", "2>3+ g-blank g-end", "3>4 g-blank g-blank g-end"}},
		{"unknown issuer", false, treeSnap([3]int64{1, 0}, [3]int64{2, 99}, [3]int64{3, 2}), []string{"0>1", "0>2+", "2>3 g-end"}},
		{"expired ones shown", false, treeSnap([3]int64{1, 1}, [3]int64{2, 1, 1}, [3]int64{3, 2}), []string{"0>1+", "1>2+ g-end", "2>3 g-blank g-end"}},
		{"what a hidden CA issued moves up", true,
			treeSnap([3]int64{1, 1}, [3]int64{2, 1, 1}, [3]int64{3, 2}, [3]int64{4, 1}, [3]int64{5, 5, 1}, [3]int64{6, 5}, [3]int64{7, 7}, [3]int64{8, 7, 1}),
			[]string{"0>1+", "1>3 g-tee", "1>4 g-end", "0>6", "0>7"}},
		{"CAs that certified each other", false,
			treeSnap([3]int64{1, 4}, [3]int64{2, 3}, [3]int64{3, 2}, [3]int64{4, 3}, [3]int64{5, 5}),
			[]string{"0>2+", "2>3+ g-end", "3>4+ g-blank g-end", "4>1 g-blank g-blank g-end", "0>5"}},
		{"and hidden", true, treeSnap([3]int64{2, 3, 1}, [3]int64{3, 2, 1}, [3]int64{4, 3}), []string{"0>4"}},
	} {
		tree := func() *certTree { return newCertTree(newIndex(c.snap), c.hide, time.Now()) }
		if got := drawTree(tree().all()); !slices.Equal(got, c.want) {
			t.Errorf("%s:\n%q, want\n%q", c.name, got, c.want)
		}
		var byLevel []Row
		var load func(parent int64)
		load = func(parent int64) {
			for _, r := range tree().part(parent, 0, func(int64, int64) string { return "" }) {
				if r.More == nil {
					byLevel = append(byLevel, r)
				} else {
					load(r.More.Parent)
				}
			}
		}
		load(0)
		if got := drawTree(byLevel); !slices.Equal(got, c.want) {
			t.Errorf("%s, by level:\n%q, want\n%q", c.name, got, c.want)
		}
	}
	// Nothing is below what is not in the list.
	tree := newCertTree(newIndex(treeSnap([3]int64{1, 1, 1}, [3]int64{2, 1})), true, time.Now())
	for _, id := range []int64{1, 99, -1} {
		if rows := tree.part(id, 0, nil); len(rows) != 0 {
			t.Errorf("%d rows below %d", len(rows), id)
		}
	}
}

// TestNestedParts loads a long tree of three levels: a part has rows of the
// level asked for only, and each CA in it a row that loads what it issued.
func TestNestedParts(t *testing.T) {
	_, srv := newTestServer(t)
	ds, _ := bigDB(t, srv, 0)
	want := map[int64]int64{} // the issuer of each
	var root, big, small int64
	fillTree(t, ds, func(add func(*testCert, string, bool, int) *testCert) {
		clear(want)
		r := add(nil, "Root", true, 3000)
		root, want[r.id] = r.id, 0
		for i := range listPart + 20 {
			ca := add(r, fmt.Sprintf("CA %d", i), true, 2000)
			want[ca.id] = root
			n := 0
			switch i {
			case 1:
				big, n = ca.id, listPart+100
			case 2:
				small, n = ca.id, 3
			}
			for k := range n {
				want[add(ca, fmt.Sprintf("d%d-%d.internal", i, k), false, 20).id] = ca.id
			}
		}
	})
	part := func(address string) []Row {
		t.Helper()
		p, ok := srv.listData(httptest.NewRecorder(), getAs(ds, strings.TrimPrefix(address, dbPath("big"))), "certs", "", nil)
		if !ok {
			t.Fatal("no list")
		}
		return p.Data["Rows"].([]Row)
	}
	got := map[int64]int64{}
	parts := map[int64]int{}
	var follow func(address string, level int64)
	follow = func(address string, level int64) {
		parts[level]++
		for _, r := range part(address) {
			switch {
			case r.More == nil && r.ParentID != level:
				t.Fatalf("%s has row %d of level %d", address, r.ID, r.ParentID)
			case r.More == nil:
				got[r.ID] = r.ParentID
			default:
				follow(r.More.URL, r.More.Parent)
			}
		}
	}
	follow("certs", 0)
	for id, by := range got { // the CA of bigDB is not in want
		if _, ok := want[id]; !ok && by == 0 {
			delete(got, id)
		}
	}
	if !maps.Equal(got, want) {
		t.Errorf("%d certificates, want %d", len(got), len(want))
	}
	if parts[0] != 1 || parts[root] != 2 || parts[big] != 2 || parts[small] != 1 || len(parts) != 4 {
		t.Errorf("parts by level: %v", parts)
	}
}
