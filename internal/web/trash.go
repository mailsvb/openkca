package web

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mailsvb/openkca/internal/db"
)

type trashRow struct {
	db.Item
	Kind     string
	Selected bool
}

// trashPage lists the items in the trash.
func (s *Server) trashPage(w http.ResponseWriter, r *http.Request) {
	p, ok := s.trashData(w, r, "", nil)
	if !ok {
		return
	}
	switch r.URL.Query().Get("notice") {
	case "restored":
		p.Notice, p.NoticeArg = "trash.notice.restored", r.URL.Query().Get("n")
	case "purged":
		p.Notice, p.NoticeArg = "trash.notice.purged", r.URL.Query().Get("n")
	}
	switch e := r.URL.Query().Get("error"); e {
	case "trash.error", "trash.error.authority":
		p.Error = e
	}
	if r.URL.Query().Get("dialog") == "empty" {
		p.Data["Dialog"] = "empty"
	}
	s.render(w, r, http.StatusOK, "trash", p)
}

// trashData lists the trash, narrowed by the search q, with the dialog
// to show open and the items to show checked.
func (s *Server) trashData(w http.ResponseWriter, r *http.Request, dialog string, selected []int64) (*page, bool) {
	ds := dbSession(r)
	items, err := ds.Handle.Trash(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return nil, false
	}
	pr := s.printer(r)
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	rows := []trashRow{}
	for _, it := range items {
		kind := db.TypeName(it.Type)
		if !matches(q, it.Name, pr.T("kind."+kind)) {
			continue
		}
		rows = append(rows, trashRow{Item: it, Kind: kind, Selected: slices.Contains(selected, it.ID)})
	}
	p := &page{Title: "trash.title", Tab: "trash", Data: map[string]any{
		"Rows": rows, "Total": len(items), "Q": r.URL.Query().Get("q"), "Dialog": dialog,
		"Selected": len(selected), "fragment": "trashrows",
	}}
	if r.Header.Get("HX-Target") != "rows" {
		delete(p.Data, "fragment")
	}
	return p, true
}

// trashMenu answers with what can be done with one item in the trash, for
// the menu of its row (see itemMenu).
func (s *Server) trashMenu(w http.ResponseWriter, r *http.Request) {
	id, ok := itemID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	ds := dbSession(r)
	items, err := ds.Handle.Trash(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, it := range items {
		if it.ID == id {
			s.render(w, r, http.StatusOK, "trashrowmenu", &page{Tab: "trash", Data: map[string]any{
				"Item": it, "P": rowPrefix, "ListBack": rowBack(r.URL.Query().Get("back"), ds.DBName)}})
			return
		}
	}
	http.NotFound(w, r)
}

// toTrash returns to the trash, with its search when a row menu sent it.
func (s *Server) toTrash(w http.ResponseWriter, r *http.Request, query string) {
	if s.afterRow(w, r, 0, query) {
		return
	}
	target := dbPath(dbSession(r).DBName) + "trash?" + query
	s.redirect(w, r, target)
}

// trashIDs reads the selected items of the trash form.
func trashIDs(r *http.Request) []int64 {
	var ids []int64
	for _, v := range r.PostForm["id"] {
		if id, err := strconv.ParseInt(v, 10, 64); err == nil && id > 0 && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	return ids
}

// confirmTrash shows the trash with the dialog that confirms an action on
// the selected items, for a form sent without JavaScript.
func (s *Server) confirmTrash(w http.ResponseWriter, r *http.Request, dialog string, ids []int64) {
	if p, ok := s.trashData(w, r, dialog, ids); ok {
		s.render(w, r, http.StatusOK, "trash", p)
	}
}

// restoreItems takes the selected items out of the trash.
func (s *Server) restoreItems(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	ids := trashIDs(r)
	if len(ids) == 0 {
		s.toTrash(w, r, "")
		return
	}
	if r.PostFormValue("confirm") != "1" {
		s.confirmTrash(w, r, "restore", ids)
		return
	}
	ds := dbSession(r)
	n, failed := 0, ""
	for _, id := range ids {
		if err := ds.Handle.Restore(r.Context(), id); err != nil {
			s.log.Warn("restore failed", "db", ds.DBName, "id", id, "err", err)
			if errors.Is(err, db.ErrAuthorityInUse) {
				failed = "trash.error.authority"
			} else if failed == "" {
				failed = "trash.error"
			}
			continue
		}
		s.log.Info("restored", "db", ds.DBName, "id", id)
		n++
	}
	q := "notice=restored&n=" + strconv.Itoa(n)
	if failed != "" {
		q = "error=" + failed
	}
	s.toTrash(w, r, q)
}

// purgeItems deletes the selected items in the trash for good, or all of
// them (POST .../trash/empty).
func (s *Server) purgeItems(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	ds := dbSession(r)
	var ids []int64
	if !strings.HasSuffix(r.URL.Path, "/empty") {
		if ids = trashIDs(r); len(ids) == 0 {
			s.toTrash(w, r, "")
			return
		}
	}
	if r.PostFormValue("confirm") != "1" {
		if ids == nil {
			s.toTrash(w, r, "dialog=empty")
			return
		}
		s.confirmTrash(w, r, "purge", ids)
		return
	}
	n, err := ds.Handle.Purge(r.Context(), ids)
	if err != nil {
		s.log.Warn("purge failed", "db", ds.DBName, "err", err)
		s.toTrash(w, r, "error=trash.error")
		return
	}
	s.log.Info("purged", "db", ds.DBName, "count", n)
	s.toTrash(w, r, "notice=purged&n="+strconv.Itoa(n))
}

const auditPageSize = 100

// auditPage shows the database's audit log, newest first, a page at a time.
func (s *Server) auditPage(w http.ResponseWriter, r *http.Request) {
	ds := dbSession(r)
	before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
	entries, err := ds.Handle.AuditLog(r.Context(), 0, before, auditPageSize+1)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var next int64
	if len(entries) > auditPageSize {
		entries = entries[:auditPageSize]
		next = entries[len(entries)-1].ID
	}
	s.render(w, r, http.StatusOK, "audit", &page{Title: "audit.title", Tab: "audit",
		Data: map[string]any{"Entries": entries, "Next": next, "Now": time.Now()}})
}
