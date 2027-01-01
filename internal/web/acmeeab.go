package web

import (
	"encoding/base64"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mailsvb/openkca/internal/acme"
	"github.com/mailsvb/openkca/internal/acmeserver"
	"github.com/mailsvb/openkca/internal/db"
)

// eabForm is the form of a binding key, as typed.
type eabForm struct {
	Name, Expires, Accounts, Names string
	Profiles                       []string
	Choices                        []eabProfile // what can be ticked, none with a single profile
	Spent                          bool         // it registers no more: its number of accounts stays
	Error                          string       // a message key
	ErrorArg                       string
}

// eabProfile is a profile a binding key may be limited to. Gone ones are only
// named in the key.
type eabProfile struct {
	Name    string
	Checked bool
	Gone    bool
}

// maxEABAccounts is the highest limit that can be typed; no number is no
// limit.
const maxEABAccounts = 1_000_000

func (f *eabForm) choices(c *db.Connector) {
	f.Choices = nil
	if len(c.Profiles) > 1 || len(f.Profiles) > 0 {
		for _, p := range c.Profiles {
			f.Choices = append(f.Choices, eabProfile{Name: p.Name, Checked: slices.Contains(f.Profiles, p.Name)})
		}
	}
	for _, n := range f.Profiles {
		if !slices.ContainsFunc(c.Profiles, func(p db.ACMEProfile) bool { return p.Name == n }) {
			f.Choices = append(f.Choices, eabProfile{Name: n, Checked: true, Gone: true})
		}
	}
}

// parseEABForm reads the form of a binding key; Error says what is wrong.
func parseEABForm(r *http.Request, c *db.Connector, spent bool) (*eabForm, db.EABOptions) {
	g := func(n string) string { return strings.TrimSpace(r.PostFormValue(n)) }
	f := &eabForm{Name: g("keyname"), Expires: g("expires"), Accounts: g("accounts"), Names: g("names"),
		Profiles: r.PostForm["profile"], Spent: spent}
	f.choices(c)
	var o db.EABOptions
	if f.Name == "" || len(f.Name) > 200 {
		f.Error = "acme.error.keyname"
		return f, o
	}
	if f.Expires != "" {
		day, err := time.Parse(time.DateOnly, f.Expires)
		if err != nil {
			f.Error = "acme.eab.error.expires"
			return f, o
		}
		o.Expires = day.Add(24*time.Hour - time.Second) // to the end of that day
	}
	if f.Accounts != "" && !spent {
		n, err := strconv.Atoi(f.Accounts)
		if err != nil || n < 1 || n > maxEABAccounts {
			f.Error = "acme.eab.error.accounts"
			return f, o
		}
		o.MaxAccounts = n
	}
	names, err := acme.ParseBindingNames(splitList(f.Names))
	if err != nil {
		f.Error, f.ErrorArg = "acme.eab.error.names", err.Error()
		return f, o
	}
	o.Names = names
	for _, p := range f.Choices {
		if p.Checked {
			o.Profiles = append(o.Profiles, p.Name)
		}
	}
	return f, o
}

// eabFormOf fills the form with a key's settings.
func eabFormOf(k *db.ACMEEABKey, c *db.Connector) *eabForm {
	f := &eabForm{Name: k.Name, Names: strings.Join(k.Names, ", "), Profiles: k.Profiles, Spent: !k.Used.IsZero()}
	if !k.Expires.IsZero() {
		f.Expires = k.Expires.UTC().Format(time.DateOnly)
	}
	if k.MaxAccounts > 0 {
		f.Accounts = strconv.Itoa(k.MaxAccounts)
	}
	f.choices(c)
	return f
}

// eabRow is a binding key in a list and on its page.
type eabRow struct {
	*db.ACMEEABKey
	State string // revoked, used, expired or active: acme.eab.state.<State>
}

func eabRowOf(k *db.ACMEEABKey, now time.Time) eabRow {
	r := eabRow{k, "active"}
	switch {
	case !k.Revoked.IsZero():
		r.State = "revoked"
	case !k.Used.IsZero():
		r.State = "used"
	case k.Expired(now):
		r.State = "expired"
	}
	return r
}

func (s *Server) acmeEABKeys(w http.ResponseWriter, r *http.Request, c *db.Connector) {
	f := &eabForm{Accounts: "1"}
	f.choices(c)
	s.renderEABKeys(w, r, http.StatusOK, c, f, nil, "")
}

// renderEABKeys shows a connector's binding keys; created and secret are a
// new key, shown this once.
func (s *Server) renderEABKeys(w http.ResponseWriter, r *http.Request, status int, c *db.Connector, f *eabForm, created *db.ACMEEABKey, secret string) {
	l, err := dbSession(r).Handle.DB.ACME().EABKeys(r.Context(), c.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rows := make([]eabRow, len(l))
	for i, k := range l {
		rows[i] = eabRowOf(k, time.Now())
	}
	cfg, _ := acme.Parse([]byte(c.Config))
	s.renderACME(w, r, status, "acmeeab", "acme.eab.title", c, map[string]any{"Rows": rows, "Created": created, "Secret": secret,
		"Required": cfg.EAB, "F": f, "URL": s.acme.BaseURL(r) + acmeserver.PathPrefix + c.Label + "/directory"})
}

func (s *Server) acmeEABCreate(w http.ResponseWriter, r *http.Request, c *db.Connector) {
	ds := dbSession(r)
	f, o := parseEABForm(r, c, false)
	if f.Error == "" && !o.Expires.IsZero() && !o.Expires.After(time.Now()) {
		f.Error = "acme.eab.error.expires"
	}
	if f.Error != "" {
		s.renderEABKeys(w, r, http.StatusBadRequest, c, f, nil, "")
		return
	}
	k, secret, err := ds.Handle.CreateEABKey(r.Context(), c, f.Name, o, ds.Keyring())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.log.Info("ACME binding key created", "db", ds.DBName, "label", c.Label, "key", k.UUID)
	f = &eabForm{Accounts: "1"}
	f.choices(c)
	s.renderEABKeys(w, r, http.StatusOK, c, f, k, base64.RawURLEncoding.EncodeToString(secret))
}

// eabKey is the binding key a request names; without one it has answered.
func (s *Server) eabKey(w http.ResponseWriter, r *http.Request, c *db.Connector) *db.ACMEEABKey {
	k, err := dbSession(r).Handle.DB.ACME().EABKey(r.Context(), c.ID, r.PathValue("uuid"))
	if err != nil {
		s.fail(w, r, err)
		return nil
	}
	if k == nil {
		http.NotFound(w, r)
	}
	return k
}

// acmeEABKey shows a binding key, or the menu of its row.
func (s *Server) acmeEABKey(w http.ResponseWriter, r *http.Request, c *db.Connector) {
	k := s.eabKey(w, r, c)
	if k == nil {
		return
	}
	data := map[string]any{"K": eabRowOf(k, time.Now())}
	if rowMenu(r, data) {
		s.renderACME(w, r, http.StatusOK, "acmeeabrowmenu", "acme.eab.title.one", c, data)
		return
	}
	s.renderEABKey(w, r, http.StatusOK, c, k, eabFormOf(k, c), data)
}

func (s *Server) renderEABKey(w http.ResponseWriter, r *http.Request, status int, c *db.Connector, k *db.ACMEEABKey, f *eabForm, data map[string]any) {
	l, err := dbSession(r).Handle.DB.ACME().AccountsOfKey(r.Context(), k.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	accounts := make([]acmeAccountRow, len(l))
	for i, a := range l {
		accounts[i] = acmeAccountRow{a, acmeAccountName(a.Contacts, a.UUID)}
	}
	data["F"], data["Accounts"] = f, accounts
	s.renderACME(w, r, status, "acmeeabkey", "acme.eab.title.one", c, data)
}

func (s *Server) acmeEABAction(w http.ResponseWriter, r *http.Request, c *db.Connector) {
	k := s.eabKey(w, r, c)
	if k == nil {
		return
	}
	ds, ctx := dbSession(r), r.Context()
	list := s.connectorPage(r, c) + "/eab"
	action := r.PathValue("action")
	var err error
	switch action {
	case "change":
		f, o := parseEABForm(r, c, !k.Used.IsZero())
		if f.Error != "" {
			s.renderEABKey(w, r, http.StatusBadRequest, c, k, f, map[string]any{"K": eabRowOf(k, time.Now()), "Dialog": ""})
			return
		}
		err = ds.Handle.ChangeEABKey(ctx, c, k, f.Name, o)
		s.acmeDone(w, r, list+"/"+k.UUID, err, "keychanged")
	case "revoke":
		var accounts, certs int
		accounts, certs, err = ds.Handle.RevokeEABKey(ctx, c, k, r.PostFormValue("revoke") != "")
		s.acmeDone(w, r, list+"/"+k.UUID, err, "keyrevoked", strconv.Itoa(accounts)+" / "+strconv.Itoa(certs))
	case "delete":
		err = ds.Handle.DeleteEABKey(ctx, c, k)
		s.acmeDone(w, r, list, err, "keydeleted")
	default:
		http.NotFound(w, r)
		return
	}
	if err == nil {
		s.log.Info("ACME binding key changed", "db", ds.DBName, "label", c.Label, "key", k.UUID, "action", action)
	}
}
