package web

import (
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/vault"
)

// Settings that are not database options but the key derivation cost of
// the unlock methods (store.Handle.KDFParams).
const (
	settingKDFMemory = "kdf_memory"
	settingKDFTime   = "kdf_time"
)

// settingChoice is one value a setting may take, with its text.
type settingChoice struct{ Value, Label string }

// settingRow is one setting of the options page: its name, description,
// current value (read only in the table) and what its dialog edits.
type settingRow struct {
	Key, Name, Help string // Name and Help translated
	Kind            string // "bool", "select", "number", "text" or "expiry"
	Value           string // stored, else the default
	Display         string // the value as the table shows it
	Default         bool   // not stored: the default applies
	Choices         []settingChoice
	Min, Max        int    // number: bounds
	Num, Unit       string // expiry: number and unit
	Units           []settingChoice
}

// settingRows lists every setting of the database, sorted by name.
func (s *Server) settingRows(r *http.Request, snap *db.Snapshot) []settingRow {
	t := s.printer(r).T
	var rows []settingRow
	for _, o := range optionKeys {
		v, ok := snap.Settings[o.key]
		if !ok {
			v = o.def
		}
		row := settingRow{Key: o.key, Name: t("optname." + o.key), Help: t(o.label), Kind: o.kind, Value: v, Default: !ok}
		switch o.kind {
		case "bool":
			row.Display = t(map[bool]string{true: "options.on", false: "options.off"}[v == "yes"])
		case "select":
			for _, c := range o.choices {
				label := c
				if o.key == "default_hash" {
					label = t(hashLabels[c])
				}
				row.Choices = append(row.Choices, settingChoice{c, label})
			}
			if !slices.ContainsFunc(row.Choices, func(c settingChoice) bool { return c.Value == v }) {
				row.Choices = append([]settingChoice{{v, v}}, row.Choices...)
			}
			row.Display = choiceLabel(row.Choices, v)
		case "expiry":
			if v != "" {
				row.Num, row.Unit = v[:len(v)-1], v[len(v)-1:]
			}
			for _, u := range o.units {
				row.Units = append(row.Units, settingChoice{string(u), t("unit.sym." + string(u))})
			}
			row.Display = row.Num + " " + choiceLabel(row.Units, row.Unit)
		case "number":
			rg := optionRanges[o.key]
			row.Min, row.Max = rg[0], rg[1]
			row.Display = v
		default:
			row.Display = v
		}
		if row.Display == "" {
			row.Display = "—"
		}
		rows = append(rows, row)
	}
	for _, d := range keyDefaults {
		_, set := snap.Settings[d.Option]
		v := defaultKey(snap.Settings, d.Group)
		row := settingRow{Key: d.Option, Name: t("optname." + d.Option), Help: t("optdesc.keydefault", t(d.Group)),
			Kind: "select", Value: v, Default: !set}
		for _, c := range groupChoices(d.Group) {
			row.Choices = append(row.Choices, settingChoice{c.Value, c.Label})
		}
		row.Display = choiceLabel(row.Choices, v)
		rows = append(rows, row)
	}
	p, _ := dbSession(r).Handle.KDFParams(r.Context())
	mem := settingRow{Key: settingKDFMemory, Name: t("optname.kdf_memory"), Help: t("optdesc.kdf_memory", vault.Default.MemoryMiB()),
		Kind: "select", Value: strconv.Itoa(p.MemoryMiB()), Default: p.MemoryMiB() == vault.Default.MemoryMiB()}
	for _, m := range vault.MemoryChoicesMiB {
		mem.Choices = append(mem.Choices, settingChoice{strconv.Itoa(m), t("options.mib", m)})
	}
	mem.Display = choiceLabel(mem.Choices, mem.Value)
	passes := settingRow{Key: settingKDFTime, Name: t("optname.kdf_time"), Help: t("optdesc.kdf_time", vault.Default.Time),
		Kind: "select", Value: strconv.Itoa(int(p.Time)), Default: p.Time == vault.Default.Time}
	for _, n := range vault.TimeChoices {
		passes.Choices = append(passes.Choices, settingChoice{strconv.Itoa(n), strconv.Itoa(n)})
	}
	passes.Display = passes.Value
	rows = append(rows, mem, passes)
	sort.SliceStable(rows, func(i, j int) bool { return strings.ToLower(rows[i].Name) < strings.ToLower(rows[j].Name) })
	return rows
}

func choiceLabel(cs []settingChoice, v string) string {
	for _, c := range cs {
		if c.Value == v {
			return c.Label
		}
	}
	return v
}

// matchSetting reports whether a row matches the search text (name,
// value or key).
func matchSetting(row settingRow, q string) bool {
	q = strings.ToLower(strings.TrimSpace(q))
	return q == "" || strings.Contains(strings.ToLower(row.Name), q) || strings.Contains(strings.ToLower(row.Display), q) ||
		strings.Contains(strings.ToLower(row.Key), q)
}

// options lists the database's settings; a row opens its dialog (?edit=
// opens it without JavaScript).
func (s *Server) options(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	snap, err := ds.Handle.Snapshot(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	q := r.URL.Query()
	all := s.settingRows(r, snap)
	var shown []settingRow
	for _, row := range all {
		if matchSetting(row, q.Get("q")) {
			shown = append(shown, row)
		}
	}
	edit := q.Get("edit")
	p := &page{Title: "options.title", Tab: "options", Data: map[string]any{
		"Settings": all, "Rows": shown, "Q": q.Get("q"), "Edit": edit, "fragment": "optrows"}}
	if e := q.Get("error"); e == "options.error.invalid" && edit != "" {
		p.Data["EditError"] = e
	}
	if q.Get("notice") == "saved" {
		for _, row := range all {
			if row.Key == q.Get("key") {
				p.Notice, p.NoticeArg = "options.saved.one", row.Name
			}
		}
	}
	s.render(w, r, http.StatusOK, "options", p)
}

// saveSetting changes one setting. It needs a recent authentication with
// one of the database's unlock methods.
func (s *Server) saveSetting(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	key := r.PathValue("key")
	back := dbPath(ds.DBName) + "options?edit=" + url.QueryEscape(key)
	bad := func() { http.Redirect(w, r, back+"&error=options.error.invalid", http.StatusSeeOther) }
	if !ds.Confirmed() {
		http.Redirect(w, r, back+"&reauth=1", http.StatusSeeOther)
		return
	}
	v := strings.TrimSpace(r.PostFormValue("value"))
	switch key {
	case settingKDFMemory, settingKDFTime:
		n, err := strconv.Atoi(v)
		p, perr := ds.Handle.KDFParams(r.Context())
		if perr != nil {
			s.fail(w, r, perr)
			return
		}
		switch {
		case err != nil:
			bad()
			return
		case key == settingKDFMemory && slices.Contains(vault.MemoryChoicesMiB, n):
			p.MemoryKiB = uint32(n) * 1024
		case key == settingKDFTime && slices.Contains(vault.TimeChoices, n):
			p.Time = uint32(n)
		default:
			bad()
			return
		}
		if err := ds.Handle.SetKDFParams(r.Context(), p); err != nil {
			s.fail(w, r, err)
			return
		}
		s.log.Info("key derivation cost changed", "db", ds.DBName, "argon2_mib", p.MemoryMiB(), "argon2_t", p.Time)
	default:
		val, ok := parseSetting(key, v, r)
		if !ok {
			if val == "" && settingKnown(key) {
				bad()
				return
			}
			http.NotFound(w, r)
			return
		}
		if err := ds.Handle.SetSettings(r.Context(), map[string]string{key: val}); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	http.Redirect(w, r, dbPath(ds.DBName)+"options?notice=saved&key="+url.QueryEscape(key), http.StatusSeeOther)
}

func settingKnown(key string) bool {
	if slices.ContainsFunc(keyDefaults, func(d keyDefault) bool { return d.Option == key }) {
		return true
	}
	for _, o := range optionKeys {
		if o.key == key {
			return true
		}
	}
	return false
}

// parseSetting checks a new value of a database option; ok is false for
// an invalid value (val "") or an unknown key (val "?").
func parseSetting(key, v string, r *http.Request) (val string, ok bool) {
	for _, d := range keyDefaults {
		if d.Option == key {
			if slices.ContainsFunc(groupChoices(d.Group), func(c keyChoice) bool { return c.Value == v }) {
				return v, true
			}
			return "", false
		}
	}
	for _, o := range optionKeys {
		if o.key != key {
			continue
		}
		switch o.kind {
		case "bool":
			if v == "yes" {
				return "yes", true
			}
			return "no", true
		case "expiry":
			n, err := strconv.Atoi(v)
			unit := r.PostFormValue("unit")
			if err != nil || n < 0 || unit == "" || len(unit) != 1 || !strings.Contains(o.units, unit) {
				return "", false
			}
			return strconv.Itoa(n) + unit, true
		case "number":
			n, err := strconv.Atoi(v)
			if rg := optionRanges[key]; err != nil || n < rg[0] || n > rg[1] {
				return "", false
			}
			return strconv.Itoa(n), true
		default:
			if len(o.choices) > 0 && !slices.Contains(o.choices, v) {
				return "", false
			}
			if key == "mandatory_dn" || key == "explicit_dn" {
				for _, a := range strings.Split(v, ",") {
					if a = strings.TrimSpace(a); a != "" {
						if _, err := pki.AttrOID(a); err != nil {
							return "", false
						}
					}
				}
			}
			return v, true
		}
	}
	return "?", false
}
