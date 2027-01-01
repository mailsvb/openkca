package web

import (
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
)

// The list of blocked keys: public keys that get no more certificates. It
// has a table of its own, which outlives the keys and certificates.

// blockedRow is a blocked key with the certificates it has.
type blockedRow struct {
	*db.BlockedKey
	Name  string // of a certificate with the key, if there is one
	Info  pki.PublicKeyInfo
	Certs []db.KeyCert
	Valid int // certificates that are neither expired nor revoked
}

func (s *Server) blockedRow(r *http.Request, k *db.BlockedKey) (blockedRow, error) {
	row := blockedRow{BlockedKey: k, Info: pki.DescribePublicKey(k.SPKI)}
	var err error
	if row.Certs, err = dbSession(r).Handle.DB.KeyCerts(r.Context(), k.SPKI); err != nil {
		return row, err
	}
	for _, c := range row.Certs {
		if row.Name == "" || c.Serial == k.Serial {
			row.Name = c.Name
		}
		if !c.Revoked && !c.Trashed && c.NotAfter.After(time.Now()) {
			row.Valid++
		}
	}
	return row, nil
}

func (s *Server) blockedRoutes(m *http.ServeMux) {
	h := func(f http.HandlerFunc) http.HandlerFunc { return s.requireServer(s.requireDB(f)) }
	m.HandleFunc("GET /db/{name}/blocked", h(s.blockedPage))
	m.HandleFunc("GET /db/{name}/blocked/{id}", h(s.blockedKeyPage))
	m.HandleFunc("POST /db/{name}/blocked/{id}/{action}", h(s.blockedAction))
	m.HandleFunc("POST /db/{name}/item/{id}/block", h(s.blockItem))
}

func (s *Server) blockedPage(w http.ResponseWriter, r *http.Request) {
	l, err := dbSession(r).Handle.DB.BlockedKeys(r.Context())
	rows := make([]blockedRow, len(l))
	for i := 0; i < len(l) && err == nil; i++ {
		rows[i], err = s.blockedRow(r, l[i])
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	p := &page{Title: "blocked.title", Tab: "keys", Data: map[string]any{"Rows": rows}}
	if r.URL.Query().Get("notice") == "unblocked" {
		p.Notice = "blocked.notice.unblocked"
	}
	s.render(w, r, http.StatusOK, "blocked", p)
}

// blockedKey is the entry a request names; without one it has answered.
func (s *Server) blockedKey(w http.ResponseWriter, r *http.Request) *db.BlockedKey {
	id, ok := itemID(r)
	if !ok {
		http.NotFound(w, r)
		return nil
	}
	k, err := dbSession(r).Handle.DB.BlockedKeyByID(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return nil
	}
	if k == nil {
		http.NotFound(w, r)
	}
	return k
}

func (s *Server) blockedKeyPage(w http.ResponseWriter, r *http.Request) {
	k := s.blockedKey(w, r)
	if k == nil {
		return
	}
	row, err := s.blockedRow(r, k)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	q := r.URL.Query()
	p := &page{Title: "blocked.title.one", Tab: "keys", Data: map[string]any{"K": row, "Dialog": q.Get("dialog"), "Now": time.Now()}}
	if q.Get("notice") == "revoked" {
		p.Notice, p.NoticeArg = "blocked.notice.revoked", q.Get("n")
	}
	s.render(w, r, http.StatusOK, "blockedkey", p)
}

func (s *Server) blockedAction(w http.ResponseWriter, r *http.Request) {
	k := s.blockedKey(w, r)
	if k == nil {
		return
	}
	ds := dbSession(r)
	list := dbPath(ds.DBName) + "blocked"
	switch r.PathValue("action") {
	case "unblock":
		if err := ds.Handle.UnblockKey(r.Context(), k); err != nil {
			s.fail(w, r, err)
			return
		}
		s.log.Info("key unblocked", "db", ds.DBName, "key", db.KeyText(k.SPKI))
		s.redirect(w, r, list+"?notice=unblocked")
	case "revoke":
		n, err := ds.Handle.RevokeBlocked(r.Context(), k)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		s.log.Info("certificates of a blocked key revoked", "db", ds.DBName, "key", db.KeyText(k.SPKI), "certificates", n)
		s.redirect(w, r, list+"/"+strconv.FormatInt(k.ID, 10)+"?"+url.Values{"notice": {"revoked"}, "n": {strconv.Itoa(n)}}.Encode())
	default:
		http.NotFound(w, r)
	}
}

// blockItem blocks the key of an item.
func (s *Server) blockItem(w http.ResponseWriter, r *http.Request) {
	id, ok := itemID(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	ds := dbSession(r)
	n, err := ds.Handle.BlockKey(r.Context(), id, r.PostFormValue("revoke") != "")
	if err != nil {
		s.log.Warn("blocking a key failed", "id", id, "err", err)
		s.afterItem(w, r, id, "error=item.error.block&dialog=block")
		return
	}
	s.log.Info("key blocked", "db", ds.DBName, "id", id, "certificates revoked", n)
	s.afterItem(w, r, id, "notice=blocked")
}
