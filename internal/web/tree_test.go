package web

import (
	"strings"
	"testing"
)

// A root with an intermediate (two leaves) and a last leaf of its own,
// then a second root: guides draw ├, └ and the line passing through.
func TestTreeGuides(t *testing.T) {
	rows := []Row{{Depth: 0}, {Depth: 1}, {Depth: 2}, {Depth: 2}, {Depth: 1}, {Depth: 0}, {Depth: 1}}
	treeGuides(rows)
	want := []string{"", "g-tee", "g-pipe g-tee", "g-pipe g-end", "g-end", "", "g-end"}
	for i, r := range rows {
		if got := strings.Join(r.Guides, " "); got != want[i] || !r.Tree {
			t.Errorf("row %d: guides %q, want %q (tree %v)", i, got, want[i], r.Tree)
		}
	}
}
