package web

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/mailsvb/openkca/internal/auth"
	"github.com/mailsvb/openkca/internal/dbsc"
)

// Sessions bound to their device (package dbsc). The login's answer offers
// it (offerDevice); a browser that can then registers a key at bindPath and
// from then on renews deviceCookie at refreshPath, on its own and before the
// requests that need it. These two never redirect: the browser holds the
// page's requests until they answered.
const (
	deviceCookie = "__Host-okca-device"
	bindPath     = "/session/bind"
	refreshPath  = "/session/refresh"
)

// offerDevice asks the browser to bind the new session to its device. DBSC
// needs HTTPS.
func (s *Server) offerDevice(w http.ResponseWriter, r *http.Request, ss *auth.ServerSession) {
	if s.cfg.NoDeviceBinding || !isSecure(r) {
		return
	}
	w.Header().Set("Secure-Session-Registration", fmt.Sprintf("(%s);path=%q;challenge=%q",
		strings.Join(dbsc.Algorithms, " "), bindPath, ss.Device.Offer()))
}

// session returns the live session of a request, nil for none; use
// refreshes its idle timer. A session bound to a device needs its cookie:
// without it the session cookie alone may be a stolen one.
func (s *Server) session(r *http.Request, use bool) *auth.ServerSession {
	token := sessionToken(r)
	ss := s.auth.Look(token)
	if ss == nil {
		return nil
	}
	// Removing or deactivating a user ends their sessions; one that was
	// just starting then ends here.
	if u, ok := s.users.ByID(ss.User); !ok || u.Disabled {
		s.auth.EndWhere("user removed or deactivated", func(x *auth.ServerSession) bool { return x.ID == ss.ID })
		return nil
	}
	cookie := ""
	if c, err := r.Cookie(deviceCookie); err == nil {
		cookie = c.Value
	}
	if !ss.Device.Allows(cookie) {
		if ss.Device.Refused(clientIP(r)) {
			detail := "the session is bound to a device that the request does not prove"
			if skip := r.Header.Get("Secure-Session-Skipped"); skip != "" && len(skip) < 200 {
				detail += fmt.Sprintf(" (the browser reports %q)", skip)
			}
			s.log.Warn("request with a session cookie refused: "+detail, "path", r.URL.Path, "ip", clientIP(r), "login", s.actor(ss))
			s.auditServerFailure(r, "server.session_refused", detail+"; login: "+s.actor(ss))
		}
		return nil
	}
	if use {
		return s.auth.Get(token)
	}
	return ss
}

// deviceBind registers the key the browser made for its session.
func (s *Server) deviceBind(w http.ResponseWriter, r *http.Request) {
	ss := s.auth.Look(sessionToken(r))
	if ss == nil || s.cfg.NoDeviceBinding || !isSecure(r) {
		s.deviceFail(w, http.StatusUnauthorized)
		return
	}
	cookie, err := ss.Device.Register(sfString(r.Header.Get("Secure-Session-Response")))
	if err != nil {
		s.log.Warn("binding a session to its device failed", "ip", clientIP(r), "err", err)
		s.deviceFail(w, http.StatusBadRequest)
		return
	}
	s.log.Info("session bound to its device", "ip", clientIP(r), "login", s.actor(ss))
	s.deviceOK(w, r, ss, cookie)
}

// deviceRefresh gives the browser a new cookie for a proof of its device's
// key. It asks without a proof first and gets a challenge: that 403 is the
// normal way. 401 tells the browser that the session is over.
func (s *Server) deviceRefresh(w http.ResponseWriter, r *http.Request) {
	id := sfString(r.Header.Get("Sec-Secure-Session-Id"))
	ss := s.auth.ByDevice(id)
	if ss == nil {
		s.deviceFail(w, http.StatusUnauthorized)
		return
	}
	proof := sfString(r.Header.Get("Secure-Session-Response"))
	err := dbsc.ErrChallenge
	if proof != "" {
		var cookie string
		if cookie, err = ss.Device.Refresh(proof); err == nil {
			s.deviceOK(w, r, ss, cookie)
			return
		}
	}
	if errors.Is(err, dbsc.ErrChallenge) {
		w.Header().Set("Secure-Session-Challenge", fmt.Sprintf("%q;id=%q", ss.Device.Challenge(), id))
		s.deviceFail(w, http.StatusForbidden)
		return
	}
	s.log.Warn("wrong proof for a session bound to a device", "ip", clientIP(r), "login", s.actor(ss), "err", err)
	s.auditServerFailure(r, "server.session_refused", "wrong proof of the device; login: "+s.actor(ss))
	s.deviceFail(w, http.StatusUnauthorized)
}

// deviceOK sets the new cookie and tells the browser which requests need it:
// those of this origin that a session answers.
func (s *Server) deviceOK(w http.ResponseWriter, r *http.Request, ss *auth.ServerSession, cookie string) {
	s.setCookie(w, r, deviceCookie, cookie, "/", int(dbsc.CookieLife/time.Second))
	exclude := func(path string) map[string]string { return map[string]string{"type": "exclude", "path": path} }
	s.writeJSON(w, http.StatusOK, map[string]any{
		"session_identifier": ss.Device.ID(),
		"refresh_url":        refreshPath,
		"scope": map[string]any{
			"include_site":        false,
			"scope_specification": []any{exclude("/static"), exclude("/login"), exclude("/.well-known"), exclude("/acme")},
		},
		"credentials": []any{map[string]string{"type": "cookie", "name": deviceCookie,
			"attributes": "Path=/; Secure; HttpOnly; SameSite=Strict"}},
	})
}

func (s *Server) deviceFail(w http.ResponseWriter, status int) {
	s.writeJSON(w, status, map[string]string{"error": http.StatusText(status)})
}

// sfString reads a structured field that is a string (RFC 9651) without
// escapes, as the browser's tokens and IDs are; parameters are ignored.
// Chrome sends its proofs without the quotes.
func sfString(v string) string {
	v = strings.TrimSpace(v)
	if q, ok := strings.CutPrefix(v, `"`); ok {
		if v, _, ok = strings.Cut(q, `"`); !ok {
			return ""
		}
	}
	if strings.ContainsAny(v, "\\\" ;,") {
		return ""
	}
	return v
}
