package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// ErrPasswordFile means that the database's password is in a file of its own
// (password_file), which OpenKCA does not change.
var ErrPasswordFile = errors.New("the database's password comes from its password_file")

// SetDatabasePassword sets the password (or background secret) of the
// database whose file is dbPath in the configuration file at file, and
// leaves the rest of the file, comments included, as it is. A database not
// listed yet is added at the end of the databases section under name. An
// empty password removes the database's password, so that OpenKCA no
// longer opens it on its own; the database stays listed.
//
// The file is checked before it is written and keeps its owner; with a
// password in it, its mode becomes 0600 (except on Windows, whose folder
// ACLs the installer restricts). A failure leaves it as it was (WriteFile).
func SetDatabasePassword(file, dbPath, name, password string) error {
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	base := filepath.Dir(file)
	dataDir := filepath.Join(base, DataDirName)
	if cur, err := Parse(b, base); err != nil {
		return fmt.Errorf("%s: %w", file, err)
	} else if d, ok := cur.database(dbPath); ok && d.PasswordFile != "" {
		return fmt.Errorf("%s: %w", file, ErrPasswordFile)
	}
	out, err := setDatabasePassword(b, dataDir, dbPath, name, password)
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	if bytes.Equal(out, b) {
		return nil
	}
	c, err := Parse(out, base)
	if err != nil {
		return fmt.Errorf("%s would not be valid: %w", file, err)
	}
	if d, ok := c.database(dbPath); !ok && password != "" || ok && d.Password != password {
		return fmt.Errorf("%s: the database's password could not be set", file)
	}
	return WriteFile(file, out, password != "")
}

// database returns the configured database whose file is path.
func (c *Config) database(path string) (Database, bool) {
	for _, d := range c.Databases {
		if samePath(d.Path, path) {
			return d, true
		}
	}
	return Database{}, false
}

func samePath(a, b string) bool {
	a, b = filepath.Clean(a), filepath.Clean(b)
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// setDatabasePassword is SetDatabasePassword on the file's text.
func setDatabasePassword(b []byte, dataDir, dbPath, name, password string) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	var root *yaml.Node
	if len(doc.Content) > 0 {
		root = doc.Content[0]
		if root.Kind != yaml.MappingNode {
			return nil, errors.New("the configuration is not a mapping")
		}
	}
	sk, sv := lookup(root, "databases")
	// The database's entry, if listed.
	var entry *yaml.Node
	if sv != nil && sv.Kind == yaml.SequenceNode {
		for _, item := range sv.Content {
			if item.Kind != yaml.MappingNode {
				continue
			}
			_, pv := lookup(item, "path")
			if pv == nil || pv.Kind != yaml.ScalarNode {
				continue
			}
			if p, err := dataPath(dataDir, pv.Value); err == nil && samePath(p, dbPath) {
				entry = item
				break
			}
		}
	}
	lines := bytes.SplitAfter(b, []byte("\n"))
	if entry != nil {
		return setEntryPassword(lines, entry, password)
	}
	if password == "" {
		return b, nil // not listed: nothing to remove
	}
	rel, err := filepath.Rel(dataDir, dbPath)
	if err != nil || strings.HasPrefix(rel, "..") {
		return nil, fmt.Errorf("%s is not inside the data folder", dbPath)
	}
	fields := [][2]string{{"name", name}, {"type", TypeFile}, {"path", filepath.ToSlash(rel)}, {"password", password}}
	entryLines := func(dash, key int) string {
		var s strings.Builder
		for i, f := range fields {
			if i == 0 {
				s.WriteString(strings.Repeat(" ", dash) + "-" + strings.Repeat(" ", key-dash-1))
			} else {
				s.WriteString(strings.Repeat(" ", key))
			}
			s.WriteString(f[0] + ": " + strconv.Quote(f[1]) + "\n")
		}
		return s.String()
	}
	switch {
	case sk == nil:
		if len(b) > 0 && b[len(b)-1] != '\n' {
			b = append(b, '\n')
		}
		return append(b, "databases:\n"+entryLines(2, 4)...), nil
	case sv.Kind == yaml.ScalarNode && sv.Tag == "!!null":
		// "databases:" with nothing (or ~, null) after it
		line := string(lines[sk.Line-1])
		if sv.Line == sk.Line && sv.Value != "" {
			i := strings.Index(line, sv.Value)
			if i < 0 {
				return nil, errors.New("databases: edit it by hand")
			}
			line = strings.TrimRight(line[:i], " \t") + line[i+len(sv.Value):]
			lines[sk.Line-1] = []byte(line)
		}
		return insertText(lines, sk.Line, entryLines(sk.Column+1, sk.Column+3)), nil
	case sv.Kind == yaml.SequenceNode && sv.Style&yaml.FlowStyle != 0 && len(sv.Content) == 0 && sv.Line == sk.Line:
		// "databases: []"
		line := string(lines[sk.Line-1])
		i := strings.Index(line[sv.Column-1:], "]")
		if line[sv.Column-1] != '[' || i < 0 {
			return nil, errors.New("databases: edit it by hand")
		}
		line = strings.TrimRight(line[:sv.Column-1], " \t") + line[sv.Column+i:]
		lines[sk.Line-1] = []byte(line)
		return insertText(lines, sk.Line, entryLines(sk.Column+1, sk.Column+3)), nil
	case sv.Kind == yaml.SequenceNode && sv.Style&yaml.FlowStyle == 0 && len(sv.Content) > 0:
		first := sv.Content[0]
		line := string(lines[first.Line-1])
		dash := len(line) - len(strings.TrimLeft(line, " "))
		key := first.Column - 1
		if first.Kind != yaml.MappingNode || first.Style&yaml.FlowStyle != 0 || dash >= len(line) || line[dash] != '-' || key <= dash {
			return nil, errors.New("databases is not a list of block mappings; edit it by hand")
		}
		return insertText(lines, lastLine(sv), entryLines(dash, key)), nil
	}
	return nil, errors.New("databases is not a list; edit it by hand")
}

// setEntryPassword sets or (password "") removes the password key of one
// database entry.
func setEntryPassword(lines [][]byte, entry *yaml.Node, password string) ([]byte, error) {
	if entry.Style&yaml.FlowStyle != 0 {
		return nil, errors.New("the database's entry is not a block mapping; edit it by hand")
	}
	k, v := lookup(entry, "password")
	if k == nil {
		if password == "" {
			return bytes.Join(lines, nil), nil
		}
		indent := strings.Repeat(" ", entry.Column-1)
		return insertText(lines, lastLine(entry), indent+"password: "+strconv.Quote(password)+"\n"), nil
	}
	null := v.Tag == "!!null" && v.Value == ""
	if v.Kind != yaml.ScalarNode || (v.Line != k.Line && !null) || v.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
		return nil, errors.New("the database's password is not a value on one line; edit it by hand")
	}
	line := string(lines[k.Line-1])
	// Remove the whole line unless the key shares it with the list's dash.
	if password == "" && strings.TrimSpace(line[:len(string([]rune(line)[:k.Column-1]))]) == "" {
		out := make([][]byte, 0, len(lines))
		out = append(out, lines[:k.Line-1]...)
		out = append(out, lines[k.Line:]...)
		return bytes.Join(out, nil), nil
	}
	start, end, err := valueSpan(line, k)
	if err != nil {
		return nil, err
	}
	quoted := strconv.Quote(password)
	if line[start-1] == ':' {
		quoted = " " + quoted
	}
	if start == end && start < len(line) && line[start] == '#' {
		quoted += " "
	}
	lines[k.Line-1] = []byte(line[:start] + quoted + line[end:])
	return bytes.Join(lines, nil), nil
}

// lastLine returns the last line (1-based) any node below n starts on.
func lastLine(n *yaml.Node) int {
	last := n.Line
	for _, c := range n.Content {
		if l := lastLine(c); l > last {
			last = l
		}
	}
	return last
}

// insertText puts text (whole lines) after line n (1-based).
func insertText(lines [][]byte, n int, text string) []byte {
	if n > len(lines) {
		n = len(lines)
	}
	if n > 0 && !bytes.HasSuffix(lines[n-1], []byte("\n")) {
		lines[n-1] = append(lines[n-1], '\n')
	}
	out := make([][]byte, 0, len(lines)+1)
	out = append(out, lines[:n]...)
	out = append(out, []byte(text))
	out = append(out, lines[n:]...)
	return bytes.Join(out, nil)
}
