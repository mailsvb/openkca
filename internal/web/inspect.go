package web

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/mailsvb/openkca/internal/codec"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/inspect"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/store"
)

// The inspector shows uploaded files without importing them: one card per
// object found, related objects stacked. The board is kept in memory for
// the server session; it holds private keys, so it is wiped when the
// session ends, on "Clear all" and after an hour without use.

const (
	inspectIdle     = time.Hour
	inspectMaxItems = 200
)

type inspectBoards struct {
	mu sync.Mutex
	m  map[string]*inspectBoard // by server session
}

// inspectBoard is one browser's inspector.
type inspectBoard struct {
	mu     sync.Mutex
	files  []*inspectFile // files still waiting for their password
	items  []*inspect.Item
	groups []*inspect.Group
	seq    int
	used   time.Time
	flash  []inspectToast // popups for the next response
}

// inspectFile is an encrypted file that could not be read yet.
type inspectFile struct {
	ID, Name string
	data     []byte
	Wrong    bool // the last password was wrong
}

type inspectToast struct{ Level, Msg string }

// get returns the board of a server session, a new one if create is set.
func (b *inspectBoards) get(owner string, create bool) *inspectBoard {
	b.mu.Lock()
	defer b.mu.Unlock()
	for id, x := range b.m {
		x.mu.Lock()
		idle := time.Since(x.used) > inspectIdle
		x.mu.Unlock()
		if idle {
			x.wipe()
			delete(b.m, id)
		}
	}
	x := b.m[owner]
	if x == nil && create {
		x = &inspectBoard{}
		b.m[owner] = x
	}
	if x != nil {
		x.mu.Lock()
		x.used = time.Now()
		x.mu.Unlock()
	}
	return x
}

// end wipes the board of an ended server session.
func (b *inspectBoards) end(owner string) {
	b.mu.Lock()
	x := b.m[owner]
	delete(b.m, owner)
	b.mu.Unlock()
	if x != nil {
		x.wipe()
	}
}

func (x *inspectBoard) wipe() {
	x.mu.Lock()
	defer x.mu.Unlock()
	for _, f := range x.files {
		clear(f.data)
	}
	for _, it := range x.items {
		it.Wipe()
	}
	x.files, x.items, x.groups = nil, nil, nil
}

func (x *inspectBoard) toast(level, msg string) {
	x.flash = append(x.flash, inspectToast{level, msg})
}

// regroup relates the items again; the caller holds the lock.
func (x *inspectBoard) regroup() { x.groups = inspect.Build(x.items) }

func (x *inspectBoard) item(id string) *inspect.Item {
	for _, it := range x.items {
		if it.ID == id {
			return it
		}
	}
	return nil
}

// add probes one file and adds what it holds; the caller holds the lock.
// It reports a file that needs a password.
func (x *inspectBoard) add(t func(string, ...any) string, name string, data []byte, opts codec.ProbeOptions) (locked bool, wrong bool) {
	label := name
	if label == "" {
		label = t("importitems.pasted")
	}
	// The objects found point into the data: they get a copy of their
	// own, as the caller clears the upload.
	res := codec.Probe(name, bytes.Clone(data), opts)
	if len(res.Objects) == 0 && len(res.Params) == 0 {
		switch {
		case res.NeedPassword:
			return true, res.PasswordWrong
		case len(res.Unrecognized) > 0:
			x.toast("error", t("inspect.rejected", label, res.Unrecognized[0]))
		default:
			x.toast("error", t("inspect.rejected.empty", label))
		}
		return false, false
	}
	if len(x.items)+len(res.Objects)+len(res.Params) > inspectMaxItems {
		x.toast("error", t("inspect.error.toomany", inspectMaxItems))
		return false, false
	}
	fileID := inspect.NewID()
	for _, o := range res.Objects {
		x.seq++
		x.items = append(x.items, inspect.FromObject(o, &res, fileID, name, x.seq))
	}
	for _, p := range res.Params {
		x.seq++
		x.items = append(x.items, inspect.FromParams(p, fileID, name, x.seq))
	}
	for _, u := range res.Unrecognized {
		x.toast("warning", t("inspect.skipped", label, u))
	}
	if res.NeedPassword {
		x.toast("warning", t("inspect.partlocked", label))
	}
	return false, false
}

func (s *Server) inspectBoard(r *http.Request, create bool) *inspectBoard {
	return s.inspect.get(serverSession(r).ID, create)
}

// inspectPage shows the inspector; ?item= and ?view= open an item's
// details or ASN.1 overlay (without JavaScript; htmx loads them alone).
func (s *Server) inspectPage(w http.ResponseWriter, r *http.Request) {
	pr := s.printer(r)
	b := s.inspectBoard(r, false)
	p := &page{Title: "inspect.title", Data: map[string]any{"Base": toolBase(r), "InDB": r.PathValue("name") != "",
		"MaxUploadMB": s.cfg.MaxUpload >> 20, "Open": "", "ImportOpen": r.URL.Query().Get("dialog") == "import"}}
	if b != nil {
		b.mu.Lock()
		p.Data["Board"] = s.inspectView(pr.T, b, r.PathValue("name") != "")
		p.Data["Toasts"] = b.flash
		b.flash = nil
		b.mu.Unlock()
	} else {
		p.Data["Board"] = &inspectBoardView{}
	}
	s.render(w, r, http.StatusOK, "inspect", p)
}

// inspectRespond answers a change: the board and its popups for htmx,
// else the page.
func (s *Server) inspectRespond(w http.ResponseWriter, r *http.Request, b *inspectBoard) {
	if !isHTMX(r) {
		http.Redirect(w, r, toolBase(r)+"inspect", http.StatusSeeOther)
		return
	}
	pr := s.printer(r)
	b.mu.Lock()
	view := s.inspectView(pr.T, b, r.PathValue("name") != "")
	toasts := b.flash
	b.flash = nil
	b.mu.Unlock()
	p := &page{Title: "inspect.title", Data: map[string]any{"Base": toolBase(r), "InDB": r.PathValue("name") != "",
		"Board": view, "Toasts": toasts, "fragment": "inspectupdate"}}
	s.render(w, r, http.StatusOK, "inspect", p)
}

// inspectUpload reads uploaded files and pasted text onto the board.
func (s *Server) inspectUpload(w http.ResponseWriter, r *http.Request) {
	pr := s.printer(r)
	b := s.inspectBoard(r, true)
	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxUpload+1<<20)
	type upload struct {
		name string
		data []byte
	}
	var files []upload
	var pw []byte
	defer func() {
		clear(pw)
		for _, f := range files {
			clear(f.data)
		}
	}()
	fail := func(key string, args ...any) {
		b.mu.Lock()
		b.toast("error", pr.T(key, args...))
		b.mu.Unlock()
		s.inspectRespond(w, r, b)
	}
	mr, err := r.MultipartReader()
	if err != nil {
		fail("importitems.error.nofile")
		return
	}
	total := int64(0)
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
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
			clear(data)
			fail("importitems.error.toolarge")
			return
		}
		switch part.FormName() {
		case "file":
			if part.FileName() != "" && len(data) > 0 {
				files = append(files, upload{part.FileName(), data})
			}
		case "pem":
			if len(bytes.TrimSpace(data)) > 0 {
				files = append(files, upload{"", data})
			}
		case "password":
			pw = data
		}
	}
	if len(files) == 0 {
		fail("importitems.error.nofile")
		return
	}
	opts := s.probeOptions(r, pw)
	b.mu.Lock()
	for _, f := range files {
		locked, wrong := b.add(pr.T, f.name, f.data, opts)
		if locked {
			b.files = append(b.files, &inspectFile{ID: inspect.NewID(), Name: f.name, data: bytes.Clone(f.data), Wrong: wrong})
		}
	}
	b.regroup()
	b.mu.Unlock()
	s.inspectRespond(w, r, b)
}

// inspectPassword reads an encrypted file with the password given.
func (s *Server) inspectPassword(w http.ResponseWriter, r *http.Request) {
	pr := s.printer(r)
	b := s.inspectBoard(r, true)
	pw := []byte(r.PostFormValue("password"))
	defer clear(pw)
	id := r.PathValue("id")
	b.mu.Lock()
	i := slices.IndexFunc(b.files, func(f *inspectFile) bool { return f.ID == id })
	if i >= 0 && len(pw) > 0 {
		f := b.files[i]
		locked, _ := b.add(pr.T, f.Name, f.data, s.probeOptions(r, pw))
		if locked {
			f.Wrong = true
			name := f.Name
			if name == "" {
				name = pr.T("importitems.pasted")
			}
			b.toast("error", pr.T("inspect.wrongpassword", name))
		} else {
			clear(f.data)
			b.files = slices.Delete(b.files, i, i+1)
			b.regroup()
		}
	}
	b.mu.Unlock()
	s.inspectRespond(w, r, b)
}

// inspectRemove takes a card (or a locked file) off the board.
func (s *Server) inspectRemove(w http.ResponseWriter, r *http.Request) {
	b := s.inspectBoard(r, true)
	id := r.PathValue("id")
	b.mu.Lock()
	b.items = slices.DeleteFunc(b.items, func(it *inspect.Item) bool {
		if it.ID == id {
			it.Wipe()
			return true
		}
		return false
	})
	b.files = slices.DeleteFunc(b.files, func(f *inspectFile) bool {
		if f.ID == id {
			clear(f.data)
			return true
		}
		return false
	})
	b.regroup()
	b.mu.Unlock()
	s.inspectRespond(w, r, b)
}

// inspectClear empties the board.
func (s *Server) inspectClear(w http.ResponseWriter, r *http.Request) {
	b := s.inspectBoard(r, true)
	b.wipe()
	s.inspectRespond(w, r, b)
}

// inspectImport hands items to the import review of the open database.
func (s *Server) inspectImport(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	back := dbPath(ds.DBName) + "inspect"
	b := s.inspectBoard(r, false)
	if err := r.ParseForm(); err != nil || b == nil {
		s.importBack(w, r, back, "", "")
		return
	}
	ids := r.PostForm["item"]
	pi := &pendingImport{}
	b.mu.Lock()
	byFile := map[string]*pendingFile{}
	for _, it := range b.items {
		if it.Kind == inspect.KindParams || !slices.Contains(ids, it.ID) {
			continue
		}
		f := byFile[it.FileID]
		if f == nil {
			f = &pendingFile{Name: it.FileName}
			byFile[it.FileID] = f
			pi.files = append(pi.files, f)
		}
		o := it.Obj
		o.DER = bytes.Clone(o.DER)
		o.Private = bytes.Clone(o.Private)
		o.PGP = bytes.Clone(o.PGP)
		o.Source = codec.Source{}
		f.Result.Objects = append(f.Result.Objects, o)
	}
	b.mu.Unlock()
	if len(pi.files) == 0 {
		s.importBack(w, r, back, "", "")
		return
	}
	if err := replan(r, ds.Handle, pi); err != nil {
		pi.Wipe()
		s.fail(w, r, err)
		return
	}
	if old, ok := ds.Pending().(*pendingImport); ok && old != pi {
		old.Wipe()
	}
	ds.SetPending(pi)
	s.importBack(w, r, back, "import-review", "")
}

// inspectOverlay renders an item's Details or ASN.1 overlay.
func (s *Server) inspectOverlay(w http.ResponseWriter, r *http.Request, what string) {
	pr := s.printer(r)
	b := s.inspectBoard(r, false)
	if b == nil {
		http.NotFound(w, r)
		return
	}
	inDB := r.PathValue("name") != ""
	b.mu.Lock()
	it := b.item(r.PathValue("id"))
	if it == nil {
		b.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	var g *inspect.Group
	for _, x := range b.groups {
		if slices.Contains(x.Items, it) {
			g = x
		}
	}
	card := s.inspectCardOf(pr.T, it, g, inDB)
	data := map[string]any{"Base": toolBase(r), "InDB": inDB, "Card": card}
	if what == "details" {
		data["Detail"] = inspectDetailOf(pr.T, it, card)
	} else {
		data["ASN1"] = inspectASN1Of(it, r.URL.Query().Get("view"))
	}
	b.mu.Unlock()
	p := &page{Title: "inspect.title", Data: data}
	if isHTMX(r) {
		p.Data["fragment"] = "inspect" + what
	} else {
		// without JavaScript: the page with the overlay open
		b.mu.Lock()
		p.Data["Board"] = s.inspectView(pr.T, b, inDB)
		b.mu.Unlock()
		p.Data["Open"] = what
		p.Data["MaxUploadMB"] = s.cfg.MaxUpload >> 20
	}
	s.render(w, r, http.StatusOK, "inspect", p)
}

func (s *Server) inspectDetails(w http.ResponseWriter, r *http.Request) {
	s.inspectOverlay(w, r, "details")
}
func (s *Server) inspectASN1(w http.ResponseWriter, r *http.Request) { s.inspectOverlay(w, r, "asn1") }

// --- views

type inspectBoardView struct {
	Groups []inspectGroupView
	Locked []*inspectFile
	Count  int
}

type inspectGroupView struct {
	Key   string
	Cards []inspectCard
	IDs   []string // importable items, for "Import all"
}

// inspectCard is one business card.
type inspectCard struct {
	ID         string
	Kind       string // cert, key, request, crl, template, params: the CSS kind
	Icon       string
	Label      string // the kind, translated
	Title      string
	Format     string
	From       string // the container it came from
	File       string
	Encrypted  string
	Item       importItem // subject, issuer, facts, band and chips
	Relations  []inspectRel
	Importable bool
	Private    bool
}

type inspectRel struct {
	Key  string // message key
	Name string
	ID   string // the other item; "" when it is not on the board
	Icon string // the other item's kind
	Note string // shown in brackets after the name, such as "Self-signed"
}

func (s *Server) inspectView(t func(string, ...any) string, b *inspectBoard, inDB bool) *inspectBoardView {
	v := &inspectBoardView{Locked: b.files, Count: len(b.items) + len(b.files)}
	for _, g := range b.groups {
		gv := inspectGroupView{Key: g.Key()}
		for _, it := range g.Items {
			c := s.inspectCardOf(t, it, g, inDB)
			gv.Cards = append(gv.Cards, c)
			if c.Importable {
				gv.IDs = append(gv.IDs, c.ID)
			}
		}
		v.Groups = append(v.Groups, gv)
	}
	return v
}

func (s *Server) inspectCardOf(t func(string, ...any) string, it *inspect.Item, g *inspect.Group, inDB bool) inspectCard {
	c := inspectCard{ID: it.ID, File: it.FileName, Importable: inDB && it.Kind != inspect.KindParams}
	if c.File == "" {
		c.File = t("importitems.pasted")
	}
	if it.Container != nil {
		c.From = it.Container.Kind
	}
	if it.Kind == inspect.KindParams {
		p := it.Params
		c.Kind, c.Icon = "params", "dh"
		c.Label = t("inspect.kind.params", p.Kind)
		c.Format = p.Encoding
		if p.Curve != "" {
			c.Title = p.Curve
			c.Item.Facts = []importFact{{Label: "inspect.fact.curve", Value: p.Curve}}
		} else {
			c.Title = t("unit.bits", p.Bits)
			c.Item.Facts = []importFact{{Label: "inspect.fact.prime", Value: t("unit.bits", p.Bits)}}
		}
		return c
	}
	o := it.Obj
	c.Item = s.importItemOf(t, 0, store.ImportPlan{Object: o, Action: store.ImportNew}, time.Now())
	c.Kind, c.Icon, c.Title = c.Item.Kind, c.Item.Icon, o.Name
	c.Format = o.Source.Encoding
	if o.Source.Format != "" && o.Source.Format != o.Source.Encoding {
		c.Format += " · " + o.Source.Format
	}
	c.Encrypted = o.Source.Encryption
	switch it.Kind {
	case inspect.KindCert:
		c.Label = t("inspect.kind.cert")
		if ca, _ := pki.CAPathLen(o.DER); ca {
			c.Label = t("inspect.kind.ca")
		}
		c.Item.Facts = append(c.Item.Facts, cnFact(pki.DescribeCert(o.DER).CommonName, c.Item.Subject))
	case inspect.KindRequest:
		c.Label = t("importitems.kind." + c.Kind)
		c.Item.Facts = append(c.Item.Facts, cnFact(pki.DescribeRequest(o.DER).CommonName, c.Item.Subject))
	case inspect.KindCRL:
		c.Label = t("importitems.kind." + c.Kind)
		if l, err := x509.ParseRevocationList(o.DER); err == nil {
			if cn := pki.CommonName(l.RawIssuer); cn != "" {
				c.Item.Issuer = cn
			}
		}
	case inspect.KindKey:
		c.Private = o.Private != nil
		c.Label = t("inspect.kind.publickey")
		if c.Private {
			c.Label = t("inspect.kind.privatekey")
		}
		if c.Encrypted != "" {
			c.Item.Facts = append(c.Item.Facts, importFact{Label: "inspect.fact.encrypted", Value: c.Encrypted})
		}
	default:
		c.Label = t("importitems.kind." + c.Kind)
	}
	if g != nil {
		seen := map[string]bool{}
		for _, rel := range g.Relations[it.ID] {
			k := rel.Kind + "/" + rel.Other.ID
			if seen[k] {
				continue
			}
			seen[k] = true
			name := rel.Other.Obj.Name
			c.Relations = append(c.Relations, inspectRel{Key: "inspect.rel." + rel.Kind, Name: name, ID: rel.Other.ID,
				Icon: kindIcons[typeKinds[rel.Other.Obj.Type]]})
		}
	}
	// The issuer is named among the relations: the item itself when it is
	// self-signed, its name on the board, else the issuer's common name.
	switch {
	case it.Kind == inspect.KindCert && c.Item.SelfSigned:
		c.Relations = append([]inspectRel{{Key: "inspect.rel.issuedby", Name: c.Title, Icon: c.Icon,
			Note: t("editor.selfsigned")}}, c.Relations...)
	case c.Item.Issuer != "" && !hasIssuerRel(c.Relations):
		c.Relations = append([]inspectRel{{Key: "inspect.rel.issuedby", Name: c.Item.Issuer, Icon: kindIcons["cert"]}}, c.Relations...)
	}
	return c
}

// cnFact is the common name tile of a certificate or request; the whole
// subject is its tooltip.
func cnFact(cn, subject string) importFact {
	if cn == "" {
		cn = "—"
	}
	return importFact{Label: "inspect.fact.cn", Value: cn, Title: subject}
}

func hasIssuerRel(rels []inspectRel) bool {
	for _, r := range rels {
		if r.Key == "inspect.rel.issuedby" || r.Key == "inspect.rel.maybeby" {
			return true
		}
	}
	return false
}

// inspectDetail is the content of the Details overlay.
type inspectDetail struct {
	Cert    *pki.CertInfo
	Req     *pki.RequestInfo
	CRL     *pki.CRLInfo
	Key     *pki.PublicKeyInfo
	Params  *codec.Params
	Comment string
	PGP     string
	Source  []importFact
}

func inspectDetailOf(t func(string, ...any) string, it *inspect.Item, c inspectCard) *inspectDetail {
	d := &inspectDetail{}
	add := func(label, value string, mono bool) {
		if value != "" {
			d.Source = append(d.Source, importFact{Label: label, Value: value, Mono: mono})
		}
	}
	add("inspect.src.file", c.File, true)
	if it.Kind == inspect.KindParams {
		d.Params = &it.Params
		add("inspect.src.encoding", it.Params.Encoding, false)
		return d
	}
	o := it.Obj
	src := o.Source
	add("inspect.src.encoding", src.Encoding, false)
	add("inspect.src.label", src.Label, true)
	add("inspect.src.format", src.Format, false)
	add("inspect.src.container", c.From, false)
	add("inspect.src.friendlyname", src.FriendlyName, false)
	if len(src.LocalKeyID) > 0 {
		add("inspect.src.localkeyid", fmt.Sprintf("%X", src.LocalKeyID), true)
	}
	add("inspect.src.encryption", src.Encryption, false)
	d.Comment, d.PGP = o.Comment, o.PGPFingerprint
	switch o.Type {
	case db.TypeCert:
		d.Cert = pki.DescribeCert(o.DER)
	case db.TypeRequest:
		d.Req = pki.DescribeRequest(o.DER)
	case db.TypeCRL:
		d.CRL = pki.DescribeCRL(o.DER)
	case db.TypeKey:
		k := pki.DescribePublicKey(o.DER)
		d.Key = &k
		v := t("importitems.fact.private.no")
		if o.Private != nil {
			v = t("importitems.fact.private.yes")
		}
		add("key.private", v, false)
	}
	return d
}

// inspectASN1View is the content of the ASN.1 overlay.
type inspectASN1View struct {
	Views   []string // the views there are: file, pkcs8, spki, container
	View    string
	Tree    *pki.ASN1Tree
	Error   string
	NotASN1 bool // the file format is not ASN.1
	Secrets bool
	Size    int
}

func inspectASN1Of(it *inspect.Item, want string) *inspectASN1View {
	v := &inspectASN1View{}
	src := map[string][]byte{}
	secret := map[string]string{} // view → secret marking format
	if it.Kind == inspect.KindParams {
		src["file"] = it.Params.DER
	} else {
		o := it.Obj
		if o.Source.Raw != nil {
			src["file"] = o.Source.Raw
			if it.Kind == inspect.KindKey && o.Private != nil && o.Source.Format != "encrypted PKCS#8" {
				secret["file"] = o.Source.Format
			}
		} else if o.Type != db.TypeTemplate {
			v.NotASN1 = true
		}
		if o.Private != nil && !bytes.Equal(o.Private, o.Source.Raw) {
			src["pkcs8"], secret["pkcs8"] = o.Private, "PKCS#8"
		}
		if it.Kind == inspect.KindKey && !bytes.Equal(o.DER, o.Source.Raw) {
			src["spki"] = o.DER
		}
		if it.Container != nil {
			src["container"], secret["container"] = it.Container.Raw, "PKCS#12"
		}
	}
	for _, k := range []string{"file", "pkcs8", "spki", "container"} {
		if src[k] != nil {
			v.Views = append(v.Views, k)
		}
	}
	if len(v.Views) == 0 {
		return v
	}
	v.View = v.Views[0]
	if slices.Contains(v.Views, want) {
		v.View = want
	}
	data := src[v.View]
	v.Size = len(data)
	tree, err := pki.ParseASN1(data)
	if err != nil {
		v.Error = err.Error()
		return v
	}
	if f := secret[v.View]; f != "" {
		pki.MarkSecrets(tree.Root, f)
	}
	v.Tree = tree
	v.Secrets = hasSecret(tree.Root)
	return v
}

func hasSecret(n *pki.ASN1Node) bool {
	if n.Secret {
		return true
	}
	return slices.ContainsFunc(n.Children, hasSecret)
}
