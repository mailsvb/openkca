package web

import "net/http"

// What a database opened read-only (store.Read) has: its pages, except for
// those that only lead to a change, and of the forms only those that take
// something out or check something. Everything else is refused, so that
// nobody believes to have changed a file that stays as it is. New routes are
// refused until they are listed here.
var (
	readOnlyForms = map[string]bool{
		"POST /db/{name}/logout":                  true,
		"POST /db/{name}/auth":                    true,
		"POST /db/{name}/methods/confirm":         true,
		"POST /db/{name}/webauthn/confirm/begin":  true,
		"POST /db/{name}/webauthn/confirm/finish": true,
		"POST /db/{name}/expert":                  true, // only how the pages look
		"POST /db/{name}/export":                  true,
		"POST /db/{name}/dump":                    true,
		"POST /db/{name}/item/{id}/check-key":     true,
		"POST /db/{name}/item/{id}/ssh":           true,
		"POST /db/{name}/item/{id}/pgp":           true,
		"POST /db/{name}/audit/verify":            true,
		"POST /db/{name}/audit/export":            true,
		"POST /db/{name}/inspect":                 true,
		"POST /db/{name}/inspect/clear":           true,
		"POST /db/{name}/inspect/{id}/password":   true,
		"POST /db/{name}/inspect/{id}/remove":     true,
		"POST /db/{name}/dh":                      true,
		"POST /db/{name}/dh/clear":                true,
		"POST /db/{name}/dh/{id}/remove":          true,
	}
	readOnlyNoPage = map[string]bool{
		"GET /db/{name}/import":                true,
		"GET /db/{name}/methods/new":           true,
		"GET /db/{name}/methods/new/{kind}":    true,
		"GET /db/{name}/new":                   true,
		"GET /db/{name}/new/{kind}":            true,
		"GET /db/{name}/new/keytype":           true,
		"GET /db/{name}/new/key":               true,
		"GET /db/{name}/new/sshkey":            true,
		"GET /db/{name}/new/pgpkey":            true,
		"GET /db/{name}/create/{profile}":      true,
		"GET /db/{name}/item/{id}/edit":        true,
		"GET /db/{name}/item/{id}/renew":       true,
		"GET /db/{name}/item/{id}/crl":         true,
		"GET /db/{name}/item/{id}/revocations": true,
	}
)

// readOnlyAllows reports whether a request is for something a database opened
// read-only has.
func readOnlyAllows(r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return !readOnlyNoPage[r.Pattern]
	}
	return readOnlyForms[r.Pattern]
}

// refuseReadOnly answers a request that would change such a database. The
// pages do not offer it.
func (s *Server) refuseReadOnly(w http.ResponseWriter, r *http.Request) {
	if wantsJSON(r) {
		s.jsonError(w, r, http.StatusForbidden, "readonly.error")
		return
	}
	s.render(w, r, http.StatusForbidden, "error", &page{Title: "error.title", Error: "readonly.error"})
}

// canImport reports whether the page belongs to a database that takes
// objects.
func canImport(r *http.Request) bool {
	ds := dbSession(r)
	return ds != nil && ds.Handle != nil && !ds.Handle.ReadOnly
}
