package web

import (
	"cmp"
	"maps"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/mailsvb/openkca/internal/auth"
)

// How the browser follows its session (app.js, dialog#session): it asks
// GET /session how long the session lasts, which does not make it last
// longer, warns before it ends, and lets the user sign in again over the
// page, so that nothing typed there is lost.

// sessionWarn is how long before its end the browser warns, at most a third
// of the idle timeout.
const sessionWarn = 2 * time.Minute

// sessionState answers GET /session.
type sessionState struct {
	SignedIn bool   `json:"signed_in"`
	CSRF     string `json:"csrf,omitempty"`
	DBOpen   bool   `json:"db_open"` // the database of ?db= is open
	Left     int    `json:"left"`    // seconds until it ends, unless it is used
	Warn     int    `json:"warn"`    // seconds before that to warn
	// Limit is what ends it: "idle", "max" (using it does not help) or "db"
	// (the database closes, the login goes on).
	Limit string `json:"limit,omitempty"`
}

func (s *Server) sessionState(ss *auth.ServerSession, dbName string) sessionState {
	if ss == nil {
		return sessionState{}
	}
	left, extends := s.auth.Left(ss)
	st := sessionState{SignedIn: true, CSRF: ss.CSRF, Limit: "idle", Warn: int(min(sessionWarn, s.cfg.IdleTimeout/3) / time.Second)}
	if !extends {
		st.Limit = "max"
	}
	if dbName != "" {
		if ds := s.dbs.Look(ss.ID, dbName); ds != nil && ds.Ready() {
			st.DBOpen = true
			// Nearly the same time is that of the login: both end.
			if l := s.dbs.Left(ds); l < left-5*time.Second {
				left, st.Limit = l, "db"
			}
		}
	}
	st.Left = int(max(left, 0) / time.Second)
	return st
}

// sessionStatus tells the browser how its session is doing. It needs none.
// Only this website's own scripts can read the answer.
func (s *Server) sessionStatus(w http.ResponseWriter, r *http.Request) {
	s.writeJSON(w, http.StatusOK, s.sessionState(s.auth.Look(sessionToken(r)), r.URL.Query().Get("db")))
}

// sessionExtend counts as use of the session and of the database of ?db=:
// "Stay signed in", or typing into a page without sending anything.
func (s *Server) sessionExtend(w http.ResponseWriter, r *http.Request) {
	ss, name := serverSession(r), r.URL.Query().Get("db")
	if name != "" {
		s.dbs.Get(ss.ID, name)
	}
	s.writeJSON(w, http.StatusOK, s.sessionState(ss, name))
}

// sessionLock signs out but leaves the page where it is: its databases are
// closed and their keys wiped, and app.js covers it until the user signed
// in again. Without app.js it leads to the login and back.
func (s *Server) sessionLock(w http.ResponseWriter, r *http.Request) {
	s.signOut(w, r, "locked")
	if wantsJSON(r) {
		s.writeJSON(w, http.StatusOK, sessionState{})
		return
	}
	http.Redirect(w, r, withNext("/login", safeNext(r.PostFormValue("back"), "/")), http.StatusSeeOther)
}

// sessionRow is one session of the Sessions page.
type sessionRow struct {
	auth.Info
	Browser, OS string // "" when unknown
	Databases   []string
	Current     bool
}

// sessionsPage lists where the user is signed in.
func (s *Server) sessionsPage(w http.ResponseWriter, r *http.Request) {
	cur := serverSession(r).ID
	var rows []sessionRow
	for _, i := range s.auth.List() {
		row := sessionRow{Info: i, Current: i.ID == cur}
		row.Browser, row.OS = describeAgent(i.Agent)
		for _, name := range slices.Sorted(maps.Keys(s.dbs.OpenDatabases(i.ID))) {
			row.Databases = append(row.Databases, s.configuredLabel(name))
		}
		if row.Current {
			rows = slices.Insert(rows, 0, row)
		} else {
			rows = append(rows, row)
		}
	}
	p := &page{Title: "sessions.title", Data: map[string]any{"Sessions": rows, "Others": len(rows) - 1,
		"Idle": shortDuration(s.cfg.IdleTimeout), "Max": shortDuration(s.cfg.MaxSession)}}
	if r.URL.Query().Get("notice") == "ended" {
		p.Notice = "sessions.notice.ended"
	}
	s.render(w, r, http.StatusOK, "sessions", p)
}

// sessionsEnd signs out one other browser, or all without an ID. This
// browser signs out with the menu.
func (s *Server) sessionsEnd(w http.ResponseWriter, r *http.Request) {
	cur, id := serverSession(r).ID, r.PathValue("id")
	n := s.auth.EndWhere("ended from another browser", func(ss *auth.ServerSession) bool {
		return ss.ID != cur && (id == "" || ss.ID == id)
	})
	s.log.Info("sessions ended from another browser", "sessions", n, "ip", clientIP(r))
	http.Redirect(w, r, "/sessions?notice=ended", http.StatusSeeOther)
}

// shortDuration writes a duration without its zero parts: "12h", "1h30m".
func shortDuration(d time.Duration) string {
	v := d.Round(time.Second).String()
	if strings.HasSuffix(v, "m0s") {
		v = strings.TrimSuffix(v, "0s")
	}
	if strings.HasSuffix(v, "h0m") {
		v = strings.TrimSuffix(v, "0m")
	}
	return v
}

// userAgent returns the browser's User-Agent, cut to a sensible length.
func userAgent(r *http.Request) string {
	ua := r.UserAgent()
	return ua[:min(len(ua), 300)]
}

// describeAgent names the browser and the system of a User-Agent, "" for
// what it does not know. Most browsers name others too, so the order
// matters.
func describeAgent(ua string) (browser, os string) {
	find := func(names [][2]string) string {
		for _, n := range names {
			if strings.Contains(ua, n[0]) {
				return n[1]
			}
		}
		return ""
	}
	return find([][2]string{{"Edg", "Edge"}, {"OPR/", "Opera"}, {"SamsungBrowser/", "Samsung Internet"},
			{"Firefox/", "Firefox"}, {"FxiOS/", "Firefox"}, {"CriOS/", "Chrome"}, {"Chrome/", "Chrome"}, {"Safari/", "Safari"}}),
		find([][2]string{{"iPhone", "iOS"}, {"iPad", "iPadOS"}, {"Android", "Android"}, {"Mac OS X", "macOS"},
			{"Windows", "Windows"}, {"CrOS", "ChromeOS"}, {"Linux", "Linux"}})
}

// wantsJSON reports whether a script asks, not a page load.
func wantsJSON(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "application/json")
}

// safeNext returns the page to go on with after a login when it is one of
// this server's below base, else "": the address comes from a link, which
// must not lead to another website.
func safeNext(next, base string) string {
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || len(next) > 2048 ||
		strings.ContainsFunc(next, func(c rune) bool { return c == '\\' || c < ' ' || c == 0x7f }) {
		return ""
	}
	u, err := url.Parse(next)
	if err != nil || u.Scheme != "" || u.Host != "" || path.Clean(u.Path) != strings.TrimSuffix(cmp.Or(u.Path, "/"), "/") && u.Path != "/" {
		return ""
	}
	if !strings.HasPrefix(u.Path, base) || u.Path == "/" && u.RawQuery == "" || strings.HasPrefix(u.Path, "/login") ||
		u.Path == "/logout" || strings.HasPrefix(u.Path, "/session/") {
		return ""
	}
	return next
}

// withNext adds next to an address that asks to sign in or to open a
// database, unless it is just the start page.
func withNext(target, next string) string {
	if next == "" || next == "/" {
		return target
	}
	sep := "?"
	if strings.Contains(target, "?") {
		sep = "&"
	}
	return target + sep + "next=" + url.QueryEscape(next)
}
