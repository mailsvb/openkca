package web

import (
	"bytes"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/mailsvb/openkca/internal/codec"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/store"
)

var typeTabs = map[int]string{db.TypeKey: "keys", db.TypeRequest: "requests", db.TypeCert: "certs", db.TypeCRL: "certs", db.TypeTemplate: "templates"}
var typeKinds = map[int]string{db.TypeKey: "key", db.TypeRequest: "request", db.TypeCert: "cert", db.TypeCRL: "crl", db.TypeTemplate: "template"}

func formIDs(vals []string) []int64 {
	var ids []int64
	seen := map[int64]bool{}
	for _, v := range vals {
		if id, err := strconv.ParseInt(v, 10, 64); err == nil && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return ids
}

// exportChoice is a format of the export form's dropdown. Chain is the
// format that adds the issuers' certificates, nil when the selection has
// none; the form offers it as a switch, not as a format of its own.
type exportChoice struct {
	codec.Format
	Chain *codec.Format
}

type exportForm struct {
	IDs       []int64
	Items     []link
	Formats   []exportChoice
	Format    int  // the ID of the chosen format, without the chain
	WithChain bool // include the chain, where the format has one
	Comment   bool
	Type      string
	OwnPass   bool   // a key with its own password is involved
	Crypt     bool   // an offered format asks for an export password
	Text      string // the export as shown in the overlay
	Filename  string
}

// Action is what to approve before the private keys are exported.
func (f *exportForm) Action() string { return exportAction(f.IDs) }

// Choice is the chosen format.
func (f *exportForm) Choice() exportChoice {
	for _, c := range f.Formats {
		if c.ID == f.Format {
			return c
		}
	}
	return exportChoice{}
}

// HasChain reports whether an offered format can include the chain.
func (f *exportForm) HasChain() bool {
	return slices.ContainsFunc(f.Formats, func(c exportChoice) bool { return c.Chain != nil })
}

// Effective is the format to write: the chosen one, or its variant with
// the chain.
func (f *exportForm) Effective() codec.Format {
	c := f.Choice()
	if f.WithChain && c.Chain != nil {
		return *c.Chain
	}
	return c.Format
}

// choose sets the format and the chain switch, which is off where the
// format has no chain. The ID of a chain format selects it as well.
func (f *exportForm) choose(id int, chain bool) bool {
	for _, c := range f.Formats {
		if c.ID == id || c.Chain != nil && c.Chain.ID == id {
			f.Format, f.WithChain = c.ID, c.Chain != nil && (chain || c.ID != id)
			return true
		}
	}
	return false
}

// exportChoices folds the formats with the chain into those without.
func exportChoices(formats []codec.Format) []exportChoice {
	chains := map[int]*codec.Format{}
	for _, f := range formats {
		if id := codec.ChainVariant(f.ID); id != 0 {
			for i := range formats {
				if formats[i].ID == id {
					chains[f.ID] = &formats[i]
				}
			}
		}
	}
	folded := map[int]bool{}
	for _, c := range chains {
		folded[c.ID] = true
	}
	var out []exportChoice
	for _, f := range formats {
		if !folded[f.ID] {
			out = append(out, exportChoice{f, chains[f.ID]})
		}
	}
	return out
}

func (s *Server) exportForm(r *http.Request, snap *db.Snapshot, ids []int64) (*exportForm, bool) {
	f := &exportForm{IDs: ids, Formats: exportChoices(store.ExportFormats(snap, ids))}
	if len(ids) == 0 || len(f.Formats) == 0 {
		return f, false
	}
	ix := newIndex(snap)
	for _, id := range ids {
		f.Items = append(f.Items, link{id, ix.names[id]})
		if k := ix.keys[id]; k != nil && k.Protection == db.ProtPassword {
			f.OwnPass = true
		}
		if c := ix.certs[id]; c != nil {
			if k := ix.keys[c.KeyID]; k != nil && k.Protection == db.ProtPassword {
				f.OwnPass = true
			}
		}
	}
	for _, x := range f.Formats {
		f.Crypt = f.Crypt || x.Flags&codec.FCrypt != 0
	}
	f.Type = typeKinds[f.Formats[0].Type]
	f.Format = f.Formats[0].ID
	return f, true
}

func (s *Server) exportPage(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	snap, err := ds.Handle.Snapshot(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	f, ok := s.exportForm(r, snap, formIDs(r.URL.Query()["id"]))
	if !ok {
		s.render(w, r, http.StatusBadRequest, "error", &page{Title: "export.title", Error: "export.error.selection"})
		return
	}
	s.render(w, r, http.StatusOK, "export", &page{Title: "export.title", Tab: typeTabs[f.Formats[0].Type], Data: map[string]any{"F": f}})
}

func (s *Server) exportSubmit(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	snap, err := ds.Handle.Snapshot(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	r.ParseForm()
	if _, set := r.PostForm["format"]; !set {
		// The list's selection, sent with its delete form: the export page.
		q := url.Values{"id": r.PostForm["id"]}
		http.Redirect(w, r, dbPath(ds.DBName)+"export?"+q.Encode(), http.StatusSeeOther)
		return
	}
	// The overlay that shows an export asks for it in the background.
	asJSON := strings.Contains(r.Header.Get("Accept"), "application/json")
	f, ok := s.exportForm(r, snap, formIDs(r.PostForm["id"]))
	if !ok {
		if asJSON {
			s.jsonError(w, r, http.StatusBadRequest, "export.error.selection")
			return
		}
		s.render(w, r, http.StatusBadRequest, "error", &page{Title: "export.title", Error: "export.error.selection"})
		return
	}
	id, _ := strconv.Atoi(r.PostFormValue("format"))
	known := f.choose(id, r.PostFormValue("chain") != "")
	f.Comment = r.PostFormValue("comment") != ""
	p := &page{Title: "export.title", Tab: typeTabs[f.Formats[0].Type], Data: map[string]any{"F": f}}
	fail := func(key string) {
		if asJSON {
			s.jsonError(w, r, http.StatusUnprocessableEntity, key)
			return
		}
		p.Error = key
		s.render(w, r, http.StatusUnprocessableEntity, "export", p)
	}
	if !known {
		fail("export.error.format")
		return
	}
	format := f.Effective()
	action := r.PostFormValue("action")
	show := action == "show-text" || action == "show-base64"
	if action == "show-text" && !format.Text() {
		fail("export.error.binary")
		return
	}
	pw, pw2 := []byte(r.PostFormValue("password")), []byte(r.PostFormValue("password2"))
	defer clear(pw)
	defer clear(pw2)
	if format.Flags&codec.FCrypt != 0 {
		if len(pw) == 0 {
			fail("export.error.nopassword")
			return
		}
		if !bytes.Equal(pw, pw2) {
			fail("export.error.mismatch")
			return
		}
	}
	// Whoever finds a session open must not be able to walk away with the
	// private keys.
	if format.Flags&codec.FPrivate != 0 {
		if asJSON {
			if !ds.TakeApproval(r.PostFormValue("approval"), f.Action()) {
				s.jsonError(w, r, http.StatusForbidden, "methods.error.confirm")
				return
			}
		} else if !s.approvedAt(w, r, f.Action(), dbPath(ds.DBName)+"export?"+url.Values{"id": r.PostForm["id"]}.Encode()) {
			return
		}
	}
	keyTry, ok := s.tryKeyPassword(r, ds)
	if !ok {
		fail("export.error.ratelimit")
		return
	}
	kr := ds.Keyring()
	res, err := ds.Handle.Export(r.Context(), store.ExportRequest{Format: format.ID, IDs: f.IDs, Password: pw, PEMComment: f.Comment,
		Keyring: kr, Keys: keyPasswords(r, snap), T: s.printer(r).T})
	keyTry(err)
	switch {
	case errors.Is(err, store.ErrNeedKeyPassword):
		fail("export.error.keypass")
		return
	case errors.Is(err, store.ErrNeedExportPassword):
		fail("export.error.nopassword")
		return
	case err != nil:
		s.log.Warn("export failed", "db", ds.DBName, "format", format.ID, "err", err)
		if asJSON {
			s.writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": s.printer(r).T("export.error.failed", err.Error())})
			return
		}
		p.Error, p.ErrorArg = "export.error.failed", err.Error()
		s.render(w, r, http.StatusUnprocessableEntity, "export", p)
		return
	}
	if format.Flags&codec.FPrivate != 0 {
		s.log.Info("private key exported", "db", ds.DBName, "items", f.IDs, "format", format.ID, "ip", clientIP(r))
	}
	if show {
		f.Text, f.Filename = string(res.Data), res.Filename
		if action == "show-base64" {
			f.Text = codec.Base64(res.Data)
		}
		if asJSON {
			s.writeJSON(w, http.StatusOK, map[string]string{"filename": f.Filename, "text": f.Text})
			return
		}
		s.render(w, r, http.StatusOK, "export", p)
		return
	}
	w.Header().Set("Content-Type", res.ContentType)
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": res.Filename}))
	w.Header().Set("Content-Length", strconv.Itoa(len(res.Data)))
	w.Write(res.Data)
}

// pendingImport is an import in review, kept in the database session.
type pendingImport struct {
	mu    sync.Mutex
	files []*pendingFile
	plans []store.ImportPlan
}

type pendingFile struct {
	Name   string
	data   []byte
	Result codec.ProbeResult
}

func (p *pendingImport) Wipe() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, f := range p.files {
		clear(f.data)
		for _, o := range f.Result.Objects {
			clear(o.Private)
		}
	}
	p.files, p.plans = nil, nil
}

func (s *Server) probeOptions(r *http.Request, pw []byte) codec.ProbeOptions {
	pr := s.printer(r)
	return codec.ProbeOptions{Password: pw, Pasted: pr.T("import.pasted"),
		KeyName: func(bits int, typ string, public bool) string {
			typ = pki.KeyTypeText(typ)
			if public {
				return pr.T("import.keyname.public", strconv.Itoa(bits), typ)
			}
			return pr.T("import.keyname", strconv.Itoa(bits), typ)
		}}
}

// replan collects the objects of all files and checks them against the
// database.
func replan(r *http.Request, h *store.Handle, p *pendingImport) error {
	var objs []codec.Object
	for _, f := range p.files {
		objs = append(objs, f.Result.Objects...)
	}
	plans, err := h.PlanImport(r.Context(), objs)
	if err != nil {
		return err
	}
	p.plans = plans
	return nil
}

// importPage keeps the old address of the import page working: it opens
// the import overlay (the review when one is pending) over a list.
func (s *Server) importPage(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	tab := r.URL.Query().Get("tab")
	if !slices.Contains([]string{"keys", "requests", "certs", "templates", "crls"}, tab) {
		tab = "certs"
	}
	dialog := "import"
	if _, ok := ds.Pending().(*pendingImport); ok {
		dialog = "import-review"
	}
	http.Redirect(w, r, dbPath(ds.DBName)+tab+"?dialog="+dialog, http.StatusSeeOther)
}

// importBack returns to the page the import overlay was opened on (back),
// with that overlay (dialog: "import" or "import-review"; "" for none)
// open again and its error.
func (s *Server) importBack(w http.ResponseWriter, r *http.Request, back, dialog, errKey string) {
	target := backPath(back, dbSession(r).DBName)
	if i := strings.IndexByte(target, '?'); i >= 0 {
		target = target[:i]
	}
	if dialog != "" {
		target += "?dialog=" + dialog
		if errKey != "" {
			target += "&error=" + errKey
		}
	}
	if isHTMX(r) {
		w.Header().Set("HX-Redirect", target)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// importUpload reads uploaded files and pasted text into a new review.
func (s *Server) importUpload(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxUpload+1<<20)
	back := ""
	fail := func(key string) { s.importBack(w, r, back, "import", key) }
	mr, err := r.MultipartReader()
	if err != nil {
		fail("importitems.error.nofile")
		return
	}
	pi := &pendingImport{}
	var pw []byte
	defer clear(pw)
	total := int64(0)
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			pi.Wipe()
			var tooBig *http.MaxBytesError
			if errors.As(err, &tooBig) {
				fail("importitems.error.toolarge")
			} else {
				fail("importitems.error.nofile")
			}
			return
		}
		data, err := io.ReadAll(io.LimitReader(part, s.cfg.MaxUpload-total+1))
		total += int64(len(data))
		if err != nil || total > s.cfg.MaxUpload {
			pi.Wipe()
			fail("importitems.error.toolarge")
			return
		}
		switch part.FormName() {
		case "file":
			if part.FileName() != "" && len(data) > 0 {
				pi.files = append(pi.files, &pendingFile{Name: part.FileName(), data: data})
			}
		case "pem":
			if len(bytes.TrimSpace(data)) > 0 {
				pi.files = append(pi.files, &pendingFile{Name: "", data: data})
			}
		case "password":
			pw = data
		case "back":
			back = string(data)
		}
	}
	if len(pi.files) == 0 {
		fail("importitems.error.nofile")
		return
	}
	opts := s.probeOptions(r, pw)
	for _, f := range pi.files {
		f.Result = codec.Probe(f.Name, f.data, opts)
	}
	if err := replan(r, ds.Handle, pi); err != nil {
		pi.Wipe()
		s.fail(w, r, err)
		return
	}
	ds.SetPending(pi)
	s.importBack(w, r, back, "import-review", "")
}

// importPassword probes the files that need a password again.
func (s *Server) importPassword(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	back := r.PostFormValue("back")
	pi, ok := ds.Pending().(*pendingImport)
	if !ok {
		s.importBack(w, r, back, "import", "")
		return
	}
	pw := []byte(r.PostFormValue("password"))
	defer clear(pw)
	opts := s.probeOptions(r, pw)
	pi.mu.Lock()
	for _, f := range pi.files {
		if f.Result.NeedPassword {
			f.Result = codec.Probe(f.Name, f.data, opts)
		}
	}
	err := replan(r, ds.Handle, pi)
	pi.mu.Unlock()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.importBack(w, r, back, "import-review", "")
}

func (s *Server) importCancel(w http.ResponseWriter, r *http.Request) {
	dbSession(r).SetPending(nil)
	s.importBack(w, r, r.PostFormValue("back"), "", "")
}

// importCommit stores the selected objects under the names entered.
func (s *Server) importCommit(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	back := r.PostFormValue("back")
	pi, ok := ds.Pending().(*pendingImport)
	if !ok {
		s.importBack(w, r, back, "import", "")
		return
	}
	pi.mu.Lock()
	plans := append([]store.ImportPlan(nil), pi.plans...)
	pi.mu.Unlock()
	var sel []int
	for _, v := range r.PostForm["sel"] {
		i, err := strconv.Atoi(v)
		if err != nil || i < 0 || i >= len(plans) || plans[i].Action == store.ImportExists {
			continue
		}
		if name := strings.TrimSpace(r.PostFormValue("name." + v)); name != "" {
			plans[i].Name = name
		}
		sel = append(sel, i)
	}
	if len(sel) == 0 {
		s.importBack(w, r, back, "import-review", "importitems.error.noselection")
		return
	}
	kr := ds.Keyring()
	res, err := ds.Handle.Import(r.Context(), plans, sel, kr, s.printer(r).T)
	if err != nil {
		s.log.Error("import failed", "db", ds.DBName, "err", err)
		s.importBack(w, r, back, "import-review", "importitems.error.failed")
		return
	}
	ds.SetPending(nil)
	s.log.Info("items imported", "db", ds.DBName, "count", len(res), "ip", clientIP(r))
	tab := typeTabs[plans[sel[0]].Type]
	http.Redirect(w, r, dbPath(ds.DBName)+tab+"?notice=imported&n="+strconv.Itoa(len(res)), http.StatusSeeOther)
}

// dump downloads the whole database, private keys included, as a ZIP
// archive of PEM files. It needs an approval.
func (s *Server) dump(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	kr := ds.Keyring()
	pw, pw2 := []byte(r.PostFormValue("password")), []byte(r.PostFormValue("password2"))
	defer clear(pw)
	defer clear(pw2)
	if len(pw) == 0 || string(pw) != string(pw2) {
		s.backWith(w, r, "error=dump.error.password")
		return
	}
	if !s.approved(w, r, actDump) {
		return
	}
	var buf bytes.Buffer
	if err := ds.Handle.Dump(r.Context(), &buf, kr, pw); err != nil {
		s.fail(w, r, err)
		return
	}
	s.log.Info("database dumped", "db", ds.DBName, "ip", clientIP(r))
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": store.FileName(ds.DBName) + ".zip"}))
	w.Write(buf.Bytes())
}
