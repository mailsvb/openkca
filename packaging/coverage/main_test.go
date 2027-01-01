package main

import (
	"encoding/xml"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The second test binary runs what the first one does not.
const profile = `mode: set
github.com/mailsvb/openkca/internal/a/x.go:1.1,2.2 3 1
github.com/mailsvb/openkca/internal/a/x.go:3.1,4.2 1 0
github.com/mailsvb/openkca/internal/a/y.go:1.1,2.2 2 0
github.com/mailsvb/openkca/cmd/b/main.go:1.1,9.2 1994 0
github.com/mailsvb/openkca/internal/a/x.go:1.1,2.2 3 0
github.com/mailsvb/openkca/internal/a/y.go:1.1,2.2 2 7
`

func TestParse(t *testing.T) {
	r, err := parse(strings.NewReader(profile))
	if err != nil {
		t.Fatal(err)
	}
	if r.Count != (Count{5, 2000}) {
		t.Errorf("total %v", r.Count)
	}
	if len(r.Packages) != 2 || r.Packages[0] != (Part{"cmd/b", Count{0, 1994}}) || r.Packages[1] != (Part{"internal/a", Count{5, 6}}) {
		t.Errorf("packages %v", r.Packages)
	}
	if len(r.Files) != 3 || r.Files[0].Name != "cmd/b/main.go" || r.Files[1].Name != "internal/a/x.go" {
		t.Errorf("files %v", r.Files)
	}
	for _, bad := range []string{"", "mode: set\n", "mode: set\nfoo\n", "mode: set\nx.go:1.1,2.2 a 1\n"} {
		if _, err := parse(strings.NewReader(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestPage(t *testing.T) {
	dir := t.TempDir()
	in, numbers := filepath.Join(dir, "cover.out"), filepath.Join(dir, "coverage.json")
	t.Setenv("GITHUB_SERVER_URL", "https://github.com")
	t.Setenv("GITHUB_REPOSITORY", "o/r")
	measure := func(commit, profile string) string {
		t.Helper()
		t.Setenv("GITHUB_SHA", commit)
		t.Setenv("GITHUB_RUN_ID", "42")
		if err := os.WriteFile(in, []byte(profile), 0o600); err != nil {
			t.Fatal(err)
		}
		var out strings.Builder
		if err := run([]string{"summary", in, numbers}, &out); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "| [internal/a](https://github.com/o/r/tree/"+commit+"/internal/a) | ") {
			t.Errorf("summary %s", out.String())
		}
		if err := run([]string{"page", numbers, dir}, io.Discard); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(dir, "README.md"))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	page := measure("1111111aaaa", profile)
	for _, want := range []string{"**0.2%** of the statements", "5 of 2,000.", "[`1111111`](https://github.com/o/r/commit/1111111aaaa)", "actions/runs/42"} {
		if !strings.Contains(page, want) {
			t.Errorf("no %q in the first page", want)
		}
	}
	if strings.Contains(page, "mermaid") || strings.Contains(page, "Change:") {
		t.Error("the first page compares with nothing")
	}
	better := strings.Replace(profile, "1994 0", "1994 1", 1)
	measure("2222222bbbb", better)
	page = measure("2222222bbbb", better) // the run was repeated
	for _, want := range []string{"**99.9%**", "Change: +99.7 points to the measurement before", "[1, 2]", "line [0.2, 99.9]", " 0 --> 100"} {
		if !strings.Contains(page, want) {
			t.Errorf("no %q in the second page:\n%s", want, page)
		}
	}
	b, err := os.ReadFile(filepath.Join(dir, "history.csv"))
	if err != nil || strings.Count(string(b), "\n") != 3 {
		t.Errorf("history %q %v", b, err)
	}
	b, err = os.ReadFile(filepath.Join(dir, "badge.svg"))
	if err != nil || !strings.Contains(string(b), ">99.9%<") || xml.Unmarshal(b, new(struct{})) != nil {
		t.Errorf("badge %s %v", b, err)
	}
	// A broken history is not overwritten.
	if err := os.WriteFile(filepath.Join(dir, "history.csv"), []byte("a,b\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"page", numbers, dir}, io.Discard); err == nil {
		t.Error("a broken history was accepted")
	}
	if err := run(nil, io.Discard); err == nil {
		t.Error("no arguments accepted")
	}
}
