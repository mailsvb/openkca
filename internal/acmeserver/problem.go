package acmeserver

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/mailsvb/openkca/internal/acme"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/store"
)

// problem is an error answered as a problem document (RFC 7807; RFC 8555,
// 6.7).
type problem struct {
	Type        string       `json:"type"`
	Detail      string       `json:"detail"`
	Status      int          `json:"status,omitempty"`
	Algorithms  []string     `json:"algorithms,omitempty"`
	Identifier  *db.ACMEName `json:"identifier,omitempty"`
	Subproblems []*problem   `json:"subproblems,omitempty"`

	header map[string]string // sent along
}

func (p *problem) Error() string { return p.Detail }

// fail makes a problem of an ACME error type.
func fail(status int, typ, format string, a ...any) *problem {
	return &problem{Type: store.ACMEErrPrefix + typ, Detail: fmt.Sprintf(format, a...), Status: status}
}

func malformed(format string, a ...any) *problem {
	return fail(http.StatusBadRequest, "malformed", format, a...)
}

func unauthorized(format string, a ...any) *problem {
	return fail(http.StatusForbidden, "unauthorized", format, a...)
}

func notFound() *problem {
	return fail(http.StatusNotFound, "malformed", "there is no such resource")
}

func unavailable() *problem {
	return fail(http.StatusServiceUnavailable, "serverInternal", "the ACME server is not available")
}

// signatureProblem answers an error of package acme's JWS functions.
func signatureProblem(err error) *problem {
	switch {
	case errors.Is(err, acme.ErrAlgorithm):
		p := fail(http.StatusBadRequest, "badSignatureAlgorithm", "%v", err)
		p.Algorithms = acme.Algorithms
		return p
	case errors.Is(err, acme.ErrKey):
		return fail(http.StatusBadRequest, "badPublicKey", "%v", err)
	}
	return malformed("%v", err)
}

func writeProblem(w http.ResponseWriter, p *problem) {
	for k, v := range p.header {
		w.Header().Set(k, v)
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(p.Status)
	json.NewEncoder(w).Encode(p)
}
