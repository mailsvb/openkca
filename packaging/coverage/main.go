// Command coverage turns a Go coverage profile into what GitHub shows of it.
// The Test workflow runs it in the repository root:
//
//	go run ./packaging/coverage summary cover.out coverage.json
//	go run ./packaging/coverage page coverage.json DIR
//
// summary prints the report in Markdown and writes the numbers to
// coverage.json. page adds them to the history in DIR, a checkout of the
// coverage branch, and writes the page and the badge there.
//
// It uses the standard library only, as page runs where the repository can be
// written to.
package main

import (
	"bufio"
	"cmp"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	module = "github.com/mailsvb/openkca/"
	// shownFiles and shownRuns are how many files and measurements a page lists.
	shownFiles = 15
	shownRuns  = 30
)

// Count is how many statements there are and how many of them tests run.
type Count struct {
	Covered, Statements int
}

// Part is a package or a file.
type Part struct {
	Name string
	Count
}

// Report is the coverage of one commit.
type Report struct {
	Count
	Packages, Files []Part
}

// Run is one line of the history.
type Run struct {
	Time   time.Time
	Commit string
	ID     string // of the workflow run
	Count
}

// percent is rounded down to one decimal: 100 means that nothing is missing.
func (c Count) percent() float64 {
	if c.Statements == 0 {
		return 0
	}
	return float64(1000*c.Covered/c.Statements) / 10
}

func (c Count) missed() int { return c.Statements - c.Covered }

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "coverage:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	repo := site{
		url:    cmp.Or(os.Getenv("GITHUB_SERVER_URL"), "https://github.com") + "/" + cmp.Or(os.Getenv("GITHUB_REPOSITORY"), "mailsvb/openkca"),
		commit: cmp.Or(os.Getenv("GITHUB_SHA"), "main"),
	}
	switch {
	case len(args) == 3 && args[0] == "summary":
		f, err := os.Open(args[1])
		if err != nil {
			return err
		}
		defer f.Close()
		r, err := parse(f)
		if err != nil {
			return err
		}
		b, err := json.Marshal(r)
		if err != nil {
			return err
		}
		if err := os.WriteFile(args[2], b, 0o644); err != nil {
			return err
		}
		_, err = fmt.Fprintf(out, "## Test coverage: %.1f%%\n\n%s of %s statements are run by a test. The line-by-line report `coverage.html` is under Artifacts on this page.\n\n%s",
			r.percent(), number(r.Covered), number(r.Statements), repo.tables(r))
		return err
	case len(args) == 3 && args[0] == "page":
		b, err := os.ReadFile(args[1])
		if err != nil {
			return err
		}
		var r Report
		if err := json.Unmarshal(b, &r); err != nil {
			return err
		}
		if r.Statements == 0 {
			return errors.New("the report is empty")
		}
		return repo.write(args[2], &r, Run{time.Now().UTC(), repo.commit, os.Getenv("GITHUB_RUN_ID"), r.Count})
	}
	return errors.New("usage: coverage summary PROFILE JSON | coverage page JSON DIR")
}

// parse reads a profile. With -coverpkg every test binary reports every block,
// which counts once and is covered if one of them ran it.
func parse(r io.Reader) (*Report, error) {
	type block struct {
		statements int
		covered    bool
	}
	blocks := map[string]block{}
	s := bufio.NewScanner(r)
	for s.Scan() {
		line := s.Text()
		if strings.HasPrefix(line, "mode:") || line == "" {
			continue
		}
		// name.go:line.column,line.column statements count
		f := strings.Fields(line)
		if len(f) != 3 || !strings.Contains(f[0], ".go:") {
			return nil, fmt.Errorf("not a line of a coverage profile: %q", line)
		}
		n, err := strconv.Atoi(f[1])
		if err != nil {
			return nil, err
		}
		blocks[f[0]] = block{n, blocks[f[0]].covered || f[2] != "0"}
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	if len(blocks) == 0 {
		return nil, errors.New("the coverage profile is empty")
	}
	var rep Report
	packages, files := map[string]Count{}, map[string]Count{}
	add := func(m map[string]Count, name string, b block) {
		c := m[name]
		c.Statements += b.statements
		if b.covered {
			c.Covered += b.statements
		}
		m[name] = c
	}
	for pos, b := range blocks {
		file := strings.TrimPrefix(pos[:strings.LastIndexByte(pos, ':')], module)
		add(files, file, b)
		add(packages, path.Dir(file), b)
		rep.Statements += b.statements
		if b.covered {
			rep.Covered += b.statements
		}
	}
	rep.Packages, rep.Files = parts(packages), parts(files)
	// Files with the most to gain first, packages by name.
	slices.SortStableFunc(rep.Files, func(a, b Part) int { return b.missed() - a.missed() })
	rep.Files = rep.Files[:min(len(rep.Files), shownFiles)]
	return &rep, nil
}

// parts are the packages or files with statements, by name.
func parts(m map[string]Count) []Part {
	var l []Part
	for name, c := range m {
		if c.Statements > 0 {
			l = append(l, Part{name, c})
		}
	}
	slices.SortFunc(l, func(a, b Part) int { return strings.Compare(a.Name, b.Name) })
	return l
}

// site is where the links of a page lead.
type site struct {
	url, commit string
}

func (s site) tables(r *Report) string {
	var b strings.Builder
	table := func(title, kind string, l []Part) {
		fmt.Fprintf(&b, "### %s\n\n| %s | Coverage | Not run | Statements |\n| --- | ---: | ---: | ---: |\n", title, strings.ToUpper(kind[:1])+kind[1:])
		for _, p := range l {
			link := "tree"
			if kind == "file" {
				link = "blob"
			}
			fmt.Fprintf(&b, "| [%s](%s/%s/%s/%s) | %.1f%% | %s | %s |\n", p.Name, s.url, link, s.commit, p.Name, p.percent(), number(p.missed()), number(p.Statements))
		}
		b.WriteString("\n")
	}
	table("Packages", "package", r.Packages)
	table("Files with the most statements no test runs", "file", r.Files)
	return b.String()
}

// write adds the run to the history in dir and writes the page and the badge.
func (s site) write(dir string, r *Report, now Run) error {
	file := filepath.Join(dir, "history.csv")
	runs, err := readHistory(file)
	if err != nil {
		return err
	}
	// Measured again: the newer result counts.
	runs = slices.DeleteFunc(runs, func(x Run) bool { return x.Commit == now.Commit })
	runs = append(runs, now)
	for _, f := range []struct{ name, text string }{
		{file, history(runs)},
		{filepath.Join(dir, "README.md"), s.page(r, runs)},
		{filepath.Join(dir, "badge.svg"), badge(r.percent())},
	} {
		if err := os.WriteFile(f.name, []byte(f.text), 0o644); err != nil {
			return err
		}
	}
	return nil
}

var header = []string{"time", "commit", "run", "covered", "statements"}

func readHistory(file string) ([]Run, error) {
	f, err := os.Open(file)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	l, err := csv.NewReader(f).ReadAll()
	if err != nil {
		return nil, err
	}
	var runs []Run
	for i, x := range l {
		if i == 0 && slices.Equal(x, header) {
			continue
		}
		if len(x) != len(header) {
			return nil, fmt.Errorf("%s, line %d: %d fields", file, i+1, len(x))
		}
		t, err1 := time.Parse(time.RFC3339, x[0])
		c, err2 := strconv.Atoi(x[3])
		n, err3 := strconv.Atoi(x[4])
		if err := errors.Join(err1, err2, err3); err != nil {
			return nil, fmt.Errorf("%s, line %d: %w", file, i+1, err)
		}
		runs = append(runs, Run{t, x[1], x[2], Count{c, n}})
	}
	return runs, nil
}

func history(runs []Run) string {
	var b strings.Builder
	w := csv.NewWriter(&b)
	w.Write(header) // a strings.Builder does not fail
	for _, r := range runs {
		w.Write([]string{r.Time.Format(time.RFC3339), r.Commit, r.ID, strconv.Itoa(r.Covered), strconv.Itoa(r.Statements)})
	}
	w.Flush()
	return b.String()
}

func (s site) page(r *Report, runs []Run) string {
	var b strings.Builder
	first, last := runs[0], runs[len(runs)-1]
	fmt.Fprintf(&b, "# Test coverage\n\n[← Back to the repository](%s)\n\n", s.url)
	fmt.Fprintf(&b, "**%.1f%%** of the statements are run by a test: %s of %s.\n\n", r.percent(), number(r.Covered), number(r.Statements))
	fmt.Fprintf(&b, "- Measured on %s for commit %s.\n", last.Time.Format(time.DateOnly), s.commitLink(last))
	if len(runs) > 1 {
		fmt.Fprintf(&b, "- Change: %s points to the measurement before, %s points to the first one on %s.\n",
			change(runs[len(runs)-2], last), change(first, last), first.Time.Format(time.DateOnly))
	}
	if last.ID != "" {
		fmt.Fprintf(&b, "- Line by line: download `coverage.html` under Artifacts of the [test run](%s/actions/runs/%s). GitHub keeps it for 90 days.\n", s.url, last.ID)
	}
	fmt.Fprintf(&b, "\nThe Test workflow writes this page after every change to `main`. [How it is measured](%s/blob/main/docs/DEVELOPMENT.md#test-coverage)\n\n", s.url)

	fmt.Fprintf(&b, "### History\n\n")
	shown := runs[max(0, len(runs)-shownRuns):]
	if len(shown) > 1 {
		b.WriteString(chart(shown))
	}
	b.WriteString("| Date | Commit | Coverage | Change | Statements |\n| --- | --- | ---: | ---: | ---: |\n")
	for i := len(runs) - 1; i >= len(runs)-len(shown); i-- {
		diff := ""
		if i > 0 {
			diff = change(runs[i-1], runs[i])
		}
		fmt.Fprintf(&b, "| %s | %s | %.1f%% | %s | %s |\n", runs[i].Time.Format(time.DateOnly), s.commitLink(runs[i]), runs[i].percent(), diff, number(runs[i].Statements))
	}
	if len(shown) < len(runs) {
		fmt.Fprintf(&b, "\nOlder measurements are in [history.csv](history.csv).\n")
	}
	b.WriteString("\n")
	b.WriteString(s.tables(r))
	return b.String()
}

func (s site) commitLink(r Run) string {
	return fmt.Sprintf("[`%s`](%s/commit/%s)", r.Commit[:min(7, len(r.Commit))], s.url, r.Commit)
}

// change is the difference in percentage points, of the numbers as shown.
func change(from, to Run) string {
	d := math.Round(to.percent()*10) - math.Round(from.percent()*10)
	if d == 0 {
		return "±0.0"
	}
	return fmt.Sprintf("%+.1f", d/10)
}

func chart(runs []Run) string {
	low, high := 100.0, 0.0
	var l, x []string
	for i, r := range runs {
		low, high = min(low, r.percent()), max(high, r.percent())
		x = append(x, strconv.Itoa(i+1))
		l = append(l, fmt.Sprintf("%.1f", r.percent()))
	}
	// the theme's own line color can hardly be seen
	return fmt.Sprintf("```mermaid\n%%%%{init: {\"themeVariables\": {\"xyChart\": {\"plotColorPalette\": \"#2a7f3f\"}}}}%%%%\n"+
		"xychart-beta\n  x-axis \"Measurement\" [%s]\n  y-axis \"Coverage in %%\" %d --> %d\n  line [%s]\n```\n\n",
		strings.Join(x, ", "), int(max(0, math.Floor(low)-1)), int(min(100, math.Ceil(high)+1)), strings.Join(l, ", "))
}

func badge(percent float64) string {
	color := "#b42318"
	switch {
	case percent >= 80:
		color = "#2a7f3f"
	case percent >= 60:
		color = "#946200"
	}
	const left = 62
	text := fmt.Sprintf("%.1f%%", percent)
	right := 14 + 7*len(text)
	return fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" width="%[1]d" height="20" role="img" aria-label="coverage: %[2]s">
<title>coverage: %[2]s</title>
<clipPath id="r"><rect width="%[1]d" height="20" rx="3"/></clipPath>
<g clip-path="url(#r)"><rect width="%[3]d" height="20" fill="#444d56"/><rect x="%[3]d" width="%[4]d" height="20" fill="%[5]s"/></g>
<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11"><text x="%[6]g" y="14">coverage</text><text x="%[7]g" y="14">%[2]s</text></g>
</svg>
`, left+right, text, left, right, color, float64(left)/2, left+float64(right)/2)
}

// number writes thousands apart: 27,701.
func number(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}
