package web

import (
	"cmp"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/store"
)

func itemID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id, err == nil
}

func (s *Server) toItem(w http.ResponseWriter, r *http.Request, id int64, query string) {
	target := dbPath(dbSession(r).DBName) + "item/" + strconv.FormatInt(id, 10)
	if query != "" {
		target += "?" + query
	}
	if isHTMX(r) {
		w.Header().Set("HX-Redirect", target)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// rowPrefix goes before the ids of a row menu's dialogs, as the page they
// are added to has dialogs of its own.
const rowPrefix = "row-"

// rowBack is the page of the table an action was started from, "" when it
// was started elsewhere or back is not a page of the database.
func rowBack(back, dbName string) string {
	if b := backPath(back, dbName); b != dbPath(dbName) {
		return b
	}
	return ""
}

// backWithQuery adds the parameters to the address back, in place of the
// one-time parameters it may still have.
func backWithQuery(back string, add url.Values) string {
	path, query, _ := strings.Cut(back, "?")
	q, _ := url.ParseQuery(query)
	for _, k := range oneTimeParams {
		q.Del(k)
	}
	for k, v := range add {
		q[k] = v
	}
	if len(q) == 0 {
		return path
	}
	return path + "?" + q.Encode()
}

// afterItem returns from an item's action to the table whose row menu
// started it, else to the item's page. A dialog that failed is named in
// row, rowdialog and rowerror: app.js opens it again over the table.
func (s *Server) afterItem(w http.ResponseWriter, r *http.Request, id int64, query string) {
	if !s.afterRow(w, r, id, query) {
		s.toItem(w, r, id, query)
	}
}

// afterRow is afterItem for any row with a menu; it reports false when the
// action was not started from one.
func (s *Server) afterRow(w http.ResponseWriter, r *http.Request, id int64, query string) bool {
	back := rowBack(r.PostFormValue("back"), dbSession(r).DBName)
	if back == "" {
		return false
	}
	q, _ := url.ParseQuery(query)
	if d := q.Get("dialog"); d != "" {
		q = url.Values{"row": {strconv.FormatInt(id, 10)}, "rowdialog": {d}, "rowerror": {q.Get("error")}}
	}
	s.redirect(w, r, backWithQuery(back, q))
	return true
}

func (s *Server) toList(w http.ResponseWriter, r *http.Request, tab, query string) {
	target := dbPath(dbSession(r).DBName) + tab
	if query != "" {
		target += "?" + query
	}
	if isHTMX(r) {
		w.Header().Set("HX-Redirect", target)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func (s *Server) renameItem(w http.ResponseWriter, r *http.Request) {
	id, ok := itemID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	ds := dbSession(r)
	name := strings.TrimSpace(r.PostFormValue("name"))
	comment := strings.ReplaceAll(r.PostFormValue("comment"), "\r\n", "\n")
	if name == "" {
		s.afterItem(w, r, id, "error=item.error.noname&dialog=rename")
		return
	}
	if err := ds.Handle.Rename(r.Context(), id, name, comment); err != nil {
		s.fail(w, r, err)
		return
	}
	s.afterItem(w, r, id, "notice=saved")
}

func (s *Server) deleteItem(w http.ResponseWriter, r *http.Request) {
	id, ok := itemID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	ds := dbSession(r)
	snap, err := ds.Handle.Snapshot(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	tab := tabOf(snap, id)
	// A revocation list is shown under its CA, so deleting one returns there.
	var ca int64
	if tab == "crls" {
		tab = "certs"
		for _, c := range snap.CRLs {
			if c.ID == id {
				ca = c.IssuerID
			}
		}
		found := false
		for _, c := range snap.Certs {
			found = found || (ca != 0 && c.ID == ca)
		}
		if !found {
			ca = 0
		}
	}
	if err := ds.Handle.Delete(r.Context(), id); err != nil {
		s.fail(w, r, err)
		return
	}
	s.log.Info("deleted", "db", ds.DBName, "id", id)
	if rowBack(r.PostFormValue("back"), ds.DBName) != "" {
		s.afterItem(w, r, id, "notice=deleted")
		return
	}
	if ca != 0 {
		s.toItem(w, r, ca, "notice=deleted")
		return
	}
	s.toList(w, r, tab, "notice=deleted")
}

// deleteItems moves the items selected in a list to the trash. Sent
// without confirm (a form sent without JavaScript), it shows the list
// with the confirmation dialog open instead.
func (s *Server) deleteItems(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	tab := r.PostFormValue("tab")
	if _, ok := columns[tab]; !ok {
		http.NotFound(w, r)
		return
	}
	ids := trashIDs(r)
	if len(ids) == 0 {
		s.toList(w, r, tab, "")
		return
	}
	if r.PostFormValue("confirm") != "1" {
		if p, ok := s.listData(w, r, tab, "delete", ids); ok {
			s.render(w, r, http.StatusOK, "list", p)
		}
		return
	}
	ds := dbSession(r)
	n, failed := 0, 0
	for i, err := range ds.Handle.DeleteItems(r.Context(), ids) {
		id := ids[i]
		if err != nil {
			s.log.Warn("delete failed", "db", ds.DBName, "id", id, "err", err)
			failed++
			continue
		}
		s.log.Info("deleted", "db", ds.DBName, "id", id)
		n++
	}
	if failed > 0 {
		s.toList(w, r, tab, "error=list.error.delete&n="+strconv.Itoa(failed))
		return
	}
	s.toList(w, r, tab, "notice=deleted.n&n="+strconv.Itoa(n))
}

func (s *Server) markSigned(w http.ResponseWriter, r *http.Request) {
	id, ok := itemID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if err := dbSession(r).Handle.MarkSigned(r.Context(), id, r.PostFormValue("signed") == "1"); err != nil {
		s.fail(w, r, err)
		return
	}
	s.afterItem(w, r, id, "notice=saved")
}

func (s *Server) extractKey(w http.ResponseWriter, r *http.Request) {
	id, ok := itemID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	kid, err := dbSession(r).Handle.ExtractPublicKey(r.Context(), id)
	if err != nil {
		s.afterItem(w, r, id, "error=item.error.extract")
		return
	}
	s.toItem(w, r, kid, "notice=created")
}

func (s *Server) toRequest(w http.ResponseWriter, r *http.Request) {
	id, ok := itemID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	ds := dbSession(r)
	snap, _ := ds.Handle.Snapshot(r.Context())
	kr := ds.Keyring()
	rid, err := ds.Handle.CertToRequest(r.Context(), id, kr, keyPasswords(r, snap))
	switch {
	case errors.Is(err, store.ErrNeedKeyPassword):
		s.afterItem(w, r, id, "error=item.error.keypass&dialog=torequest")
	case err != nil:
		s.log.Warn("transform to request failed", "id", id, "err", err)
		s.afterItem(w, r, id, "error=item.error.torequest")
	default:
		s.toItem(w, r, rid, "notice=created")
	}
}

// keyPassword sets or resets a key's own password.
func (s *Server) keyPassword(w http.ResponseWriter, r *http.Request) {
	id, ok := itemID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	ds := dbSession(r)
	kr := ds.Keyring()
	var kp store.KeyPasswords
	if cur := r.PostFormValue("current"); cur != "" {
		kp = store.KeyPasswords{id: []byte(cur)}
	}
	var err error
	if r.PostFormValue("action") == "reset" {
		err = ds.Handle.ResetKeyPassword(r.Context(), id, kr, kp)
	} else {
		n1, n2 := r.PostFormValue("new"), r.PostFormValue("new2")
		if n1 == "" || n1 != n2 {
			s.afterItem(w, r, id, "error=keypw.error.mismatch&dialog=password")
			return
		}
		err = ds.Handle.SetKeyPassword(r.Context(), id, kr, kp, []byte(n1))
	}
	switch {
	case errors.Is(err, store.ErrNeedKeyPassword), errors.Is(err, pki.ErrWrongPassword):
		s.afterItem(w, r, id, "error=keypw.error.current&dialog=password")
	case err != nil:
		s.fail(w, r, err)
	default:
		s.log.Info("key password changed", "db", ds.DBName, "id", id, "action", r.PostFormValue("action"))
		s.afterItem(w, r, id, "notice=keypw")
	}
}

// setExpert switches the expert fields on or off and returns to the page
// the form names (a page of the same database).
func (s *Server) setExpert(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	v := "no"
	if r.PostFormValue("expert") == "yes" {
		v = "yes"
	}
	if err := ds.Handle.SetSettings(r.Context(), map[string]string{"expert": v}); err != nil {
		s.fail(w, r, err)
		return
	}
	http.Redirect(w, r, backPath(r.PostFormValue("back"), ds.DBName), http.StatusSeeOther)
}

// backPath is back when it is a path below the database's pages, else
// the database's home.
func backPath(back, db string) string {
	base := dbPath(db)
	if !strings.HasPrefix(back, base) || strings.ContainsAny(back, "\\\r\n") || strings.Contains(back[1:], "//") {
		return base
	}
	return back
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func (s *Server) duplicateTemplate(w http.ResponseWriter, r *http.Request) {
	id, ok := itemID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	nid, err := dbSession(r).Handle.DuplicateTemplate(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.toItem(w, r, nid, "notice=created")
}

func (s *Server) toTemplate(w http.ResponseWriter, r *http.Request) {
	id, ok := itemID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	tid, err := dbSession(r).Handle.TemplateFromItem(r.Context(), id)
	if err != nil {
		s.log.Warn("transform to template failed", "id", id, "err", err)
		s.afterItem(w, r, id, "error=item.error.totemplate")
		return
	}
	s.toItem(w, r, tid, "notice=created")
}

// oidRow is one row of the OID resolver: the long name, and the short
// (OpenSSL) name under it when that differs.
type oidRow struct {
	pki.OIDInfo
	Name string
}

// oidKinds are the kinds of the OID registry, in the order of the filter.
var oidKinds = []string{"attribute", "extension", "eku", "signature", "curve", "policy", "other"}

// sortedOIDs is the OID registry in numeric order, for the resolver.
var sortedOIDs = sync.OnceValue(func() []pki.OIDInfo {
	list := slices.Clone(pki.OIDs())
	slices.SortStableFunc(list, func(a, b pki.OIDInfo) int { return pki.CompareOID(a.OID, b.OID) })
	return list
})

// oidPage is the OID resolver: every known OID, narrowed by the search q
// and the kind.
func (s *Server) oidPage(w http.ResponseWriter, r *http.Request) {
	q, kind := r.URL.Query().Get("q"), r.URL.Query().Get("kind")
	if !slices.Contains(oidKinds, kind) {
		kind = ""
	}
	pr := s.printer(r)
	all := sortedOIDs()
	rows := []oidRow{}
	for _, x := range all {
		if (kind == "" || x.Kind == kind) && pki.MatchOID(q, x, pr.T("oid.kind."+x.Kind)) {
			row := oidRow{OIDInfo: x, Name: x.Long}
			if row.Name == "" || strings.EqualFold(row.Name, row.Short) {
				row.Name, row.Short = cmp.Or(row.Name, row.Short), ""
			}
			rows = append(rows, row)
		}
	}
	p := &page{Title: "oid.title", Data: map[string]any{"Q": q, "Kind": kind, "Kinds": oidKinds,
		"Rows": rows, "Total": len(all), "Base": toolBase(r), "fragment": "oidrows"}}
	if r.Header.Get("HX-Target") != "rows" {
		delete(p.Data, "fragment")
	}
	s.render(w, r, http.StatusOK, "oid", p)
}
