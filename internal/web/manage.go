package web

import (
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/mailsvb/openkca/internal/store"
	"github.com/mailsvb/openkca/internal/vault"
)

// backTo sends the browser to path with the query, with HX-Redirect for
// htmx requests.
func backTo(w http.ResponseWriter, r *http.Request, path, query string) {
	target := path + "?" + query
	if isHTMX(r) {
		w.Header().Set("HX-Redirect", target)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// newDBPage is the "New database" screen: the choice between creating and
// importing a database (/new), or the form of either (/new/create,
// /new/import).
func (s *Server) newDBPage(w http.ResponseWriter, r *http.Request) {
	mode := r.PathValue("mode")
	if mode != "" && mode != "create" && mode != "import" {
		http.NotFound(w, r)
		return
	}
	p := &page{Title: "newdb.title", Data: map[string]any{"Mode": mode,
		"MaxUploadMB": s.cfg.MaxUpload >> 20, "MinLen": store.MinPasswordLen, "Folder": s.store.Dir}}
	if e := r.URL.Query().Get("error"); mode != "" && strings.HasPrefix(e, mode+".error.") {
		p.Error = e
	}
	s.render(w, r, http.StatusOK, "newdb", p)
}

// createDB creates a new, empty database in the data folder.
func (s *Server) createDB(w http.ResponseWriter, r *http.Request) {
	name := r.PostFormValue("name")
	pw := []byte(r.PostFormValue("password"))
	again := []byte(r.PostFormValue("password2"))
	defer clear(pw)
	defer clear(again)
	if string(pw) != string(again) {
		backTo(w, r, "/new/create", "error=create.error.mismatch")
		return
	}
	err := s.store.Create(r.Context(), name, pw, vault.Default)
	switch {
	case errors.Is(err, store.ErrShortPassword):
		backTo(w, r, "/new/create", "error=create.error.short")
	case errors.Is(err, store.ErrBadName):
		backTo(w, r, "/new/create", "error=create.error.name")
	case errors.Is(err, store.ErrExists):
		backTo(w, r, "/new/create", "error=create.error.exists")
	case err != nil:
		s.log.Error("create database failed", "name", name, "err", err)
		backTo(w, r, "/new/create", "error=create.error.failed")
	default:
		s.auditServer(r.Context(), "server.database_create", name) // the new database's own log has it already
		s.log.Info("database created", "db", name, "ip", clientIP(r))
		backTo(w, r, "/", "notice=created&name="+url.QueryEscape(name)+"&db="+url.QueryEscape(name))
	}
}

// importDB stores an uploaded .xdb or .okca file. The body is streamed part by
// part straight into a temporary file in the data folder. In the desktop app
// the field "import" says that this is wanted; without it, the database is
// opened read-only, and nothing is stored.
func (s *Server) importDB(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxUpload+1<<20) // room for the multipart framing
	mr, err := r.MultipartReader()
	if err != nil {
		backTo(w, r, "/new/import", "error=import.error.nofile")
		return
	}
	var part *multipart.Part
	keep := s.cfg.Desktop == nil
	for {
		part, err = mr.NextPart()
		if err != nil {
			backTo(w, r, "/new/import", "error=import.error.nofile")
			return
		}
		if part.FormName() == "file" && part.FileName() != "" {
			break
		}
		if part.FormName() == "import" {
			keep = true
		}
		io.Copy(io.Discard, part)
	}
	take := s.store.Upload
	if !keep {
		take = s.store.Read
	}
	name, err := take(r.Context(), part.FileName(), part, s.cfg.MaxUpload)
	var rej *store.RejectedError
	var tooBig *http.MaxBytesError
	switch {
	case errors.Is(err, store.ErrTooLarge), errors.As(err, &tooBig):
		backTo(w, r, "/new/import", "error=import.error.toolarge")
	case errors.As(err, &rej):
		s.log.Warn("import refused", "file", part.FileName(), "status", rej.Status, "detail", rej.Detail)
		backTo(w, r, "/new/import", "error=import.error."+string(rej.Status))
	case err != nil:
		s.log.Error("import failed", "file", part.FileName(), "err", err)
		backTo(w, r, "/new/import", "error=import.error.failed")
	case !keep:
		s.log.Info("database opened read-only", "db", name, "file", part.FileName())
		backTo(w, r, "/", "db="+url.QueryEscape(name))
	default:
		if err := s.auditServer(r.Context(), "server.database_upload", name+" from "+part.FileName()); err != nil {
			if info, err := s.store.Lookup(r.Context(), name); err == nil {
				os.Remove(info.Path)
			}
			backTo(w, r, "/new/import", "error=import.error.failed")
			return
		}
		s.log.Info("database imported", "db", name, "file", part.FileName(), "ip", clientIP(r))
		backTo(w, r, "/", "db="+url.QueryEscape(name))
	}
}
