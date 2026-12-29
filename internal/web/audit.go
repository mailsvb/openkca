package web

import (
	"context"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/mailsvb/openkca/internal/audit"
	"github.com/mailsvb/openkca/internal/auth"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/store"
)

// auditServer records an event in the server's own audit log. An error is
// logged; the caller must not go on with what it could not record.
func (s *Server) auditServer(ctx context.Context, action, detail string) error {
	_, err := s.recordServer(ctx, db.AuditEntry{Action: action, Detail: detail})
	return err
}

func (s *Server) recordServer(ctx context.Context, e db.AuditEntry) (int64, error) {
	id, err := s.cfg.Audit.Record(ctx, e)
	if err != nil {
		s.log.Error("writing the server's audit log failed", "action", e.Action, "err", err)
	}
	return id, err
}

// auditServerAs is auditServer for who is just signing in with l.
func (s *Server) auditServerAs(r *http.Request, l auth.Login, action, detail string) error {
	return s.auditServer(audit.WithActor(audit.WithClient(r.Context(), clientIP(r)), s.actorOf(l)), action, detail)
}

// auditServerFailure records something that failed or was refused, before
// anyone may be signed in.
func (s *Server) auditServerFailure(r *http.Request, action, detail string) {
	ctx := audit.WithClient(r.Context(), clientIP(r))
	if ss := serverSession(r); ss != nil {
		ctx = audit.WithActor(ctx, s.actor(ss))
	} else {
		ctx = audit.WithActor(ctx, "unknown")
	}
	s.recordServer(ctx, db.AuditEntry{Action: action, Outcome: audit.Failure, Detail: detail})
}

const auditPageSize = 100

// auditFilter is the form above the log, as typed.
type auditFilter struct {
	Text, Category, Outcome, From, To string
}

// parseAuditFilter reads the form's values; what is not valid is left out.
// Both days are in UTC, as every time OpenKCA shows, and included.
func parseAuditFilter(v url.Values) (auditFilter, audit.Filter) {
	in := auditFilter{Text: strings.TrimSpace(v.Get("q"))}
	f := audit.Filter{Text: in.Text}
	if c := v.Get("category"); audit.ValidCategory(c) {
		in.Category, f.Category = c, c
	}
	if o := v.Get("outcome"); o == audit.Success || o == audit.Failure {
		in.Outcome, f.Outcome = o, o
	}
	if t, err := time.Parse(time.DateOnly, v.Get("from")); err == nil {
		in.From, f.From = v.Get("from"), t
	}
	if t, err := time.Parse(time.DateOnly, v.Get("to")); err == nil {
		in.To, f.To = v.Get("to"), t.AddDate(0, 0, 1)
	}
	return in, f
}

func (f auditFilter) query() url.Values {
	q := url.Values{}
	for k, v := range map[string]string{"q": f.Text, "category": f.Category, "outcome": f.Outcome, "from": f.From, "to": f.To} {
		if v != "" {
			q.Set(k, v)
		}
	}
	return q
}

// serverCategories are the categories that occur in the server's own log.
var serverCategories = []string{"access", "database", "audit", "server"}

// auditSource is the log a page shows: a database's or the server's.
type auditSource struct {
	base   string // the page's address
	log    string // the log's name in exports
	file   string // the start of an export's file name
	server bool
	find   func(ctx context.Context, f audit.Filter) ([]db.AuditEntry, error)
	verify func(ctx context.Context) (audit.Report, error)
	export func(ctx context.Context, f audit.Filter, format string) (func(fn func(db.AuditEntry) error) error, error)
}

func (s *Server) dbAuditSource(r *http.Request) auditSource {
	ds := dbSession(r)
	return auditSource{base: dbPath(ds.DBName) + "audit", log: ds.DBName, file: store.FileName(ds.DBName),
		find: ds.Handle.FindAudit, verify: ds.Handle.VerifyAudit, export: ds.Handle.ExportAudit}
}

func (s *Server) serverAuditSource(*http.Request) auditSource {
	return auditSource{base: "/events", log: audit.ServerLog, file: "server", server: true, find: s.cfg.Audit.List,
		verify: func(ctx context.Context) (audit.Report, error) {
			rep, err := s.cfg.Audit.Verify(ctx)
			if err != nil {
				return rep, err
			}
			_, err = s.recordServer(ctx, store.VerifyEvent(rep))
			return rep, err
		},
		export: func(ctx context.Context, f audit.Filter, format string) (func(func(db.AuditEntry) error) error, error) {
			last, err := s.recordServer(ctx, store.ExportEvent(f, format))
			if err != nil {
				return nil, err
			}
			return func(fn func(db.AuditEntry) error) error { return s.cfg.Audit.Each(ctx, f, last, fn) }, nil
		}}
}

// auditPage shows a log, newest first, a page at a time.
func (s *Server) auditPage(source func(*http.Request) auditSource) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { s.renderAudit(w, r, source(r), r.URL.Query(), nil) }
}

func (s *Server) renderAudit(w http.ResponseWriter, r *http.Request, src auditSource, v url.Values, rep *audit.Report) {
	in, f := parseAuditFilter(v)
	f.Before, _ = strconv.ParseInt(v.Get("before"), 10, 64)
	f.Limit = auditPageSize + 1
	entries, err := src.find(r.Context(), f)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	older := ""
	if len(entries) > auditPageSize {
		entries = entries[:auditPageSize]
		q := in.query()
		q.Set("before", strconv.FormatInt(entries[len(entries)-1].ID, 10))
		older = src.base + "?" + q.Encode()
	}
	title, cats := "audit.title", audit.Categories[:len(audit.Categories)-1] // no server events in a database
	if src.server {
		title, cats = "audit.server.title", serverCategories
	}
	s.render(w, r, http.StatusOK, "audit", &page{Title: title, Tab: "audit", Data: map[string]any{
		"Entries": entries, "Older": older, "Base": src.base, "Server": src.server, "F": in, "Filtered": f.Active(),
		"Categories": cats, "Report": rep}})
}

// auditVerify checks a log and shows the result above it.
func (s *Server) auditVerify(source func(*http.Request) auditSource) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		src := source(r)
		rep, err := src.verify(r.Context())
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if !rep.OK() {
			s.log.Error("the audit log is not intact", "log", src.log, "problem", rep.Problem, "entry", rep.ProblemID)
		}
		s.renderAudit(w, r, src, url.Values{}, &rep)
	}
}

// auditExport downloads the entries the filter selects, oldest first.
func (s *Server) auditExport(source func(*http.Request) auditSource) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		src := source(r)
		r.ParseForm()
		_, f := parseAuditFilter(r.PostForm)
		format, ctype := audit.CSV, "text/csv; charset=utf-8"
		if r.PostForm.Get("format") == audit.JSONL {
			format, ctype = audit.JSONL, "application/x-ndjson"
		}
		each, err := src.export(r.Context(), f, format)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		name := src.file + "-audit-" + time.Now().UTC().Format("20060102-150405") + "." + format
		w.Header().Set("Content-Type", ctype)
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
		out, err := audit.NewWriter(w, format, src.log)
		if err == nil {
			if err = each(out.Write); err == nil {
				err = out.Close()
			}
		}
		if err != nil {
			s.log.Error("exporting the audit log failed", "log", src.log, "err", err)
			panic(http.ErrAbortHandler) // the browser must not take the part for the whole
		}
	}
}
