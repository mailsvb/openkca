package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/store"
)

// StatsInterval is how often the dashboard's certificate statistics are
// computed again on their own.
var StatsInterval = 15 * time.Minute

// keySlot gives each key type the chart names its own colour (pie-c1 …
// pie-c8 in style.css), so that a colour always means the same key type;
// any other key type counts as "other".
var keySlot = map[string]int{"RSA": 1, "ECDSA": 2, "Ed25519": 3, "ML-DSA": 4, "Ed448": 5, "RSA-PSS": 6,
	"SLH-DSA": 7, "DSA": 8}

// statsData is what the dashboard's certificate statistics are made of:
// every database in the data folder by itself, as not everybody sees all.
type statsData struct {
	Updated time.Time
	DBs     []dbStats
}

// dbStats counts one database's live certificates.
type dbStats struct {
	Name, Label string
	Skipped     bool // it could not be read
	Total       int
	Status      map[string]int // by certState
	Keys        map[string]int // by keyFamily
}

// certStats are the dashboard's certificate statistics over the databases
// the user may know about.
type certStats struct {
	Updated   time.Time
	Databases int      // databases read
	Skipped   []string // databases that could not be read (labels)
	Total     int      // live certificates
	Status    []pieSlice
	KeyTypes  []pieSlice
}

// pieSlice is one slice of a donut chart. Dash and Offset are the circle's
// stroke-dasharray and stroke-dashoffset on a path length of 100.
type pieSlice struct {
	Key    string // CSS class suffix
	Label  string // message key (Raw false) or text (Raw true)
	Raw    bool
	N      int
	Pct    string
	Dash   string
	Offset string
}

// statsCache holds the last statistics; refreshes run one at a time.
type statsCache struct {
	run sync.Mutex
	mu  sync.Mutex
	cur *statsData
}

func (c *statsCache) get() *statsData {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cur
}

// refreshStats computes the statistics again and keeps them.
func (s *Server) refreshStats(ctx context.Context) *statsData {
	s.stats.run.Lock()
	defer s.stats.run.Unlock()
	st := s.readStats(ctx, time.Now())
	s.stats.mu.Lock()
	s.stats.cur = st
	s.stats.mu.Unlock()
	return st
}

// runStats computes the statistics at once and then every StatsInterval
// until ctx ends.
func (s *Server) runStats(ctx context.Context) {
	s.refreshStats(ctx)
	t := time.NewTicker(StatsInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.refreshStats(ctx)
		}
	}
}

// certState classifies a certificate like the certificate list does
// (statusOf): revoked, expired, expiring or valid; one that is not valid
// yet counts as valid.
func certState(c *db.Cert, revs map[string]*db.Revocation, settings map[string]string, now time.Time) string {
	if _, ok := revs[revKey(c.IssuerID, c.Serial)]; ok && c.IssuerID != c.ID {
		return "revoked"
	}
	switch {
	case noExpiry(c):
		return "valid"
	case c.NotAfter.Before(now):
		return "expired"
	case expiryWarn(settings["cert_expiry"], c.NotBefore, c.NotAfter).Before(now):
		return "expiring"
	}
	return "valid"
}

// certKey describes a certificate's public key without decoding the rest of
// the certificate, unless Go's parser rejects it.
func certKey(c *db.Cert) pki.PublicKeyInfo {
	spki, err := pki.CertSPKI(c.DER)
	if err != nil {
		return pki.DescribeCert(c.DER).PublicKey
	}
	return pki.DescribePublicKey(spki)
}

// keyFamily names a certificate's key type for the chart.
func keyFamily(pk pki.PublicKeyInfo) string {
	a := pk.Algorithm
	switch {
	case pk.Composite != "":
		return "Composite " + pk.Composite
	case a == "EC":
		return "ECDSA"
	case strings.HasPrefix(a, "ML-DSA"):
		return "ML-DSA"
	case strings.HasPrefix(a, "SLH-DSA"):
		return "SLH-DSA"
	case strings.HasPrefix(a, "ML-KEM"):
		return "ML-KEM"
	case a == "" || a == "unknown" || strings.Count(a, ".") > 1:
		return ""
	}
	return a
}

var statusOrder = []string{"valid", "expiring", "expired", "revoked"}

// readStats reads every database in the data folder.
func (s *Server) readStats(ctx context.Context, now time.Time) *statsData {
	data := &statsData{Updated: now}
	infos, err := s.store.Scan(ctx)
	if err != nil {
		s.log.Warn("listing databases for the statistics failed", "err", err)
	}
	for _, info := range infos {
		d := dbStats{Name: info.Name, Label: info.Label, Status: map[string]int{}, Keys: map[string]int{}}
		if info.XCA || info.Status != store.Supported {
			d.Skipped = true
			data.DBs = append(data.DBs, d)
			continue
		}
		snap, err := s.store.ReadSnapshot(ctx, info.Name)
		if err != nil {
			if !errors.Is(err, store.ErrNotCurrent) {
				s.log.Warn("reading a database for the statistics failed", "db", info.Name, "err", err)
			}
			d.Skipped = true
			data.DBs = append(data.DBs, d)
			continue
		}
		revs := map[string]*db.Revocation{}
		for _, r := range snap.Revocations {
			revs[revKey(r.CAID, r.Serial)] = r
		}
		for _, c := range snap.Certs {
			d.Total++
			d.Status[certState(c, revs, snap.Settings, now)]++
			d.Keys[keyFamily(certKey(c))]++
		}
		data.DBs = append(data.DBs, d)
	}
	return data
}

// view adds up the databases see lets through; nil before the first
// statistics are there.
func (data *statsData) view(see func(name string) bool) *certStats {
	if data == nil {
		return nil
	}
	st := &certStats{Updated: data.Updated}
	status := map[string]int{}
	keys := map[string]int{}
	for _, d := range data.DBs {
		switch {
		case !see(d.Name):
			continue
		case d.Skipped:
			st.Skipped = append(st.Skipped, d.Label)
			continue
		}
		st.Databases++
		st.Total += d.Total
		for k, n := range d.Status {
			status[k] += n
		}
		for k, n := range d.Keys {
			keys[k] += n
		}
	}
	for _, k := range statusOrder {
		if n := status[k]; n > 0 {
			st.Status = append(st.Status, pieSlice{Key: k, Label: "stats.status." + k, N: n})
		}
	}
	type kv struct {
		k string
		n int
	}
	var list []kv
	other := 0
	for k, n := range keys {
		if _, ok := keySlot[k]; ok {
			list = append(list, kv{k, n})
		} else {
			other += n
		}
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].n != list[j].n {
			return list[i].n > list[j].n
		}
		return keySlot[list[i].k] < keySlot[list[j].k]
	})
	for _, e := range list {
		st.KeyTypes = append(st.KeyTypes, pieSlice{Key: fmt.Sprintf("c%d", keySlot[e.k]), Label: e.k, Raw: true, N: e.n})
	}
	if other > 0 {
		st.KeyTypes = append(st.KeyTypes, pieSlice{Key: "other", Label: "stats.other", N: other})
	}
	layout(st.Status, st.Total)
	layout(st.KeyTypes, st.Total)
	return st
}

// layout sets the slices' percentages and their arcs on a circle of path
// length 100, starting at the top, a small gap between slices.
func layout(sl []pieSlice, total int) {
	if total == 0 {
		return
	}
	gap := 0.0
	if len(sl) > 1 {
		gap = 0.6
	}
	pos := 0.0
	for i := range sl {
		share := 100 * float64(sl[i].N) / float64(total)
		arc := max(share-gap, 0.2)
		sl[i].Pct = fmt.Sprintf("%.0f%%", share)
		if share > 0 && share < 1 {
			sl[i].Pct = "<1%"
		}
		sl[i].Dash = fmt.Sprintf("%.3f %.3f", arc, 100-arc)
		// The circle starts at 3 o'clock; 25 moves it to 12 o'clock.
		sl[i].Offset = fmt.Sprintf("%.3f", 25-pos)
		pos += share
	}
}

// backgroundCounts returns how many databases are open in the background
// and how many of their connectors serve requests, of those see lets
// through.
func (s *Server) backgroundCounts(ctx context.Context, see func(name string) bool) (dbs, connectors int) {
	for _, d := range s.cfg.Background.Databases() {
		if !see(d.Name) {
			continue
		}
		dbs++
		snap, err := d.Handle.Snapshot(ctx)
		if err != nil {
			continue
		}
		for _, c := range snap.Connectors {
			if s.problemOf(ctx, d.Name, snap, c) == "" {
				connectors++
			}
		}
	}
	return dbs, connectors
}

// statsRefresh computes the statistics now; htmx swaps the panel, a plain
// form post goes back to the dashboard.
func (s *Server) statsRefresh(w http.ResponseWriter, r *http.Request) {
	st := s.refreshStats(r.Context()).view(s.visible(r))
	if !isHTMX(r) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.render(w, r, http.StatusOK, "databases", &page{Title: "home.title",
		Data: map[string]any{"Stats": st, "fragment": "certstats"}})
}
