package web

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"

	"github.com/mailsvb/openkca/internal/auth"
)

// Desktop makes the server the user interface of the desktop app
// (package desktop): the app's window is its only browser. Nobody signs in,
// nothing ends after a while, and there are no connectors, no databases open
// in the background and no passkeys, which all need a server.
type Desktop struct {
	// Addr is the address the app listens on, 127.0.0.1:<port>. Requests
	// for any other host are refused.
	Addr string
	// Save asks where to save a file, suggesting name; "" when the user
	// decided not to.
	Save func(name string) (path string, err error)
	// Print prints the window's page.
	Print func()
	// Failed tells the user that a file could not be saved.
	Failed func(err error)
}

// desktopStart is where the app's window begins: the address carries a
// token that is good once, so that no other program on the computer gets in.
const desktopStart = "/desktop/start"

// maxSaveText is the largest text that POST /desktop/save takes, in bytes.
const maxSaveText = 64 << 10

// startToken is the token of desktopStart until it was used.
type startToken struct {
	mu    sync.Mutex
	token string
}

func (t *startToken) take(token string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(t.token)) != 1 {
		return false
	}
	t.token = ""
	return true
}

// DesktopURL returns the address the app's window opens. It works once.
func (s *Server) DesktopURL() string {
	token := auth.NewID()
	s.start.mu.Lock()
	s.start.token = token
	s.start.mu.Unlock()
	return "http://" + s.cfg.Desktop.Addr + desktopStart + "?t=" + url.QueryEscape(token)
}

func (s *Server) desktopRoutes(m *http.ServeMux) {
	m.HandleFunc("GET "+desktopStart, s.desktopBegin)
	m.HandleFunc("POST /desktop/save", s.requireServer(s.desktopSave))
	m.HandleFunc("POST /desktop/print", s.requireServer(s.desktopPrint))
}

// desktopBegin starts the window's session.
func (s *Server) desktopBegin(w http.ResponseWriter, r *http.Request) {
	if !s.start.take(r.URL.Query().Get("t")) {
		if s.session(r, false) != nil { // the window loaded it again
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		desktopRefused(w)
		return
	}
	if s.startServerSession(w, r, s.users.Admin(), "desktop app", nil) == nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// desktopRefused answers whoever is not the app's window.
func desktopRefused(w http.ResponseWriter) {
	http.Error(w, "This address belongs to the OpenKCA app and works only in its window.", http.StatusForbidden)
}

// desktopSave saves a text the page shows, such as a backup code: a
// browser would make the file itself.
func (s *Server) desktopSave(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": r.PostFormValue("name")}))
	w.Write([]byte(r.PostFormValue("text")))
}

func (s *Server) desktopPrint(w http.ResponseWriter, _ *http.Request) {
	s.cfg.Desktop.Print()
	w.WriteHeader(http.StatusNoContent)
}

// serveDesktop serves a request of the app's window. A download does not
// go to the window, which has no downloads: the file is saved where the user
// says, and the window keeps its page.
func (s *Server) serveDesktop(w http.ResponseWriter, r *http.Request) {
	// A website whose name leads to this computer must not get in either.
	if r.Host != s.cfg.Desktop.Addr {
		desktopRefused(w)
		return
	}
	if r.URL.Path == "/desktop/save" {
		r.Body = http.MaxBytesReader(w, r.Body, maxSaveText)
	}
	sw := &saveWriter{ResponseWriter: w}
	s.serve(sw, r)
	if !sw.saving {
		return
	}
	defer func() { clear(sw.data.Bytes()) }() // it may be a private key
	if err := s.saveFile(sw.name, sw.data.Bytes()); err != nil {
		s.log.Error("saving a file failed", "name", sw.name, "err", err)
		s.cfg.Desktop.Failed(err)
	}
	h := w.Header()
	for _, k := range []string{"Content-Type", "Content-Disposition", "Content-Length"} {
		h.Del(k)
	}
	w.WriteHeader(http.StatusNoContent) // the window stays where it is
}

func (s *Server) saveFile(name string, data []byte) error {
	path, err := s.cfg.Desktop.Save(name)
	if err != nil || path == "" {
		return err
	}
	// Only for this user: it may hold a private key. An existing file,
	// which the user chose to replace, keeps its permissions.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Close())
}

// saveWriter keeps an answer that is a file to save.
type saveWriter struct {
	http.ResponseWriter
	wrote, saving bool
	name          string
	data          bytes.Buffer
}

func (w *saveWriter) WriteHeader(status int) {
	if w.wrote {
		return
	}
	w.wrote = true
	if kind, p, err := mime.ParseMediaType(w.Header().Get("Content-Disposition")); err == nil && kind == "attachment" && status == http.StatusOK {
		w.saving, w.name = true, saveName(p["filename"])
		return
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *saveWriter) Write(b []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	if w.saving {
		return w.data.Write(b)
	}
	return w.ResponseWriter.Write(b)
}

// saveName makes name a file name that every system accepts.
func saveName(name string) string {
	name = strings.Map(func(c rune) rune {
		if c < ' ' || strings.ContainsRune(`<>:"/\|?*`, c) {
			return '_'
		}
		return c
	}, name)
	if name = strings.Trim(name, " ."); name == "" {
		return "openkca"
	}
	return name
}
