package web

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// A form that starts a lengthy job (creating a key, signing a CRL) opens a
// "running" popup in the browser and sends the popup's id as the form value
// "activity". The page with the result carries the id back (render puts it
// on the result's popup), so the browser turns that same popup green or
// red instead of opening another one.

// activityID is what the browser chooses as a popup's id.
var activityID = regexp.MustCompile(`^[a-z0-9-]{6,40}$`)

// activityOf returns the request's activity id, "" for none or an invalid
// one. It never reads a request body itself: on a POST it looks at the form
// only once the handler parsed it, else at the query.
func activityOf(r *http.Request) string {
	var v string
	if r.Form != nil {
		v = r.Form.Get("activity")
	} else {
		v = r.URL.Query().Get("activity")
	}
	if !activityID.MatchString(v) {
		return ""
	}
	return v
}

// activityWriter adds a POST's activity id to the redirect that answers
// it, whichever handler wrote the redirect.
type activityWriter struct {
	http.ResponseWriter
	r     *http.Request
	wrote bool
}

func (a *activityWriter) Unwrap() http.ResponseWriter { return a.ResponseWriter }

func (a *activityWriter) WriteHeader(status int) {
	if !a.wrote {
		a.wrote = true
		if id := activityOf(a.r); id != "" {
			h := a.Header()
			if status >= 300 && status < 400 {
				if loc := h.Get("Location"); loc != "" {
					h.Set("Location", withActivity(loc, id))
				}
			}
			if loc := h.Get("HX-Redirect"); loc != "" {
				h.Set("HX-Redirect", withActivity(loc, id))
			}
		}
	}
	a.ResponseWriter.WriteHeader(status)
}

func (a *activityWriter) Write(b []byte) (int, error) {
	if !a.wrote {
		a.WriteHeader(http.StatusOK)
	}
	return a.ResponseWriter.Write(b)
}

// withActivity adds activity=id to a redirect target.
func withActivity(target, id string) string {
	u, err := url.Parse(target)
	if err != nil || u.Query().Has("activity") {
		return target
	}
	sep := "?"
	if strings.Contains(target, "?") {
		sep = "&"
	}
	if i := strings.IndexByte(target, '#'); i >= 0 {
		if !strings.Contains(target[:i], "?") {
			sep = "?"
		}
		return target[:i] + sep + "activity=" + id + target[i:]
	}
	return target + sep + "activity=" + id
}
