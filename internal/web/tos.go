package web

import "net/http"

// termsSections are the parts of the built-in terms of service, in the
// order of the page.
var termsSections = []string{"service", "agree", "trust", "warranty", "liability", "changes"}

// termsPage shows the terms of service of the ACME connectors that do not
// name their own. Everybody may read it: a client agrees to it before it
// has an account.
func (s *Server) termsPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusOK, "tos", &page{Title: "tos.title", Data: map[string]any{"Sections": termsSections}})
}
