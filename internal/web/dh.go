package web

import (
	"context"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"mime"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mailsvb/openkca/internal/auth"
	"github.com/mailsvb/openkca/internal/pki"
)

// Diffie-Hellman parameters (XCA's "Generate DH parameter") are generated
// in the background, several at a time, and shown as cards until the
// server session ends, "Clear all" or an hour without use. They are never
// stored in a database.

const (
	dhIdle       = time.Hour
	dhMaxRunning = 3  // jobs running at once per session
	dhMaxCards   = 20 // cards per session; the oldest finished one goes
)

// dhJob is one generation.
type dhJob struct {
	ID      string
	Bits    int
	Started time.Time
	Tried   atomic.Int64
	cancel  context.CancelFunc

	mu     sync.Mutex
	done   bool
	result []byte
	err    error
	ended  time.Time
}

func (j *dhJob) state() (done bool, result []byte, err error, ended time.Time) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.done, j.result, j.err, j.ended
}

func (j *dhJob) running() bool {
	done, _, _, _ := j.state()
	return !done
}

// dhBoard is one browser's DH parameters, newest first.
type dhBoard struct {
	mu   sync.Mutex
	jobs []*dhJob
	used time.Time
}

func (x *dhBoard) find(id string) *dhJob {
	x.mu.Lock()
	defer x.mu.Unlock()
	for _, j := range x.jobs {
		if j.ID == id {
			return j
		}
	}
	return nil
}

// remove cancels and drops the job with id, or all jobs for "".
func (x *dhBoard) remove(id string) {
	x.mu.Lock()
	defer x.mu.Unlock()
	keep := x.jobs[:0]
	for _, j := range x.jobs {
		if id == "" || j.ID == id {
			j.cancel()
			continue
		}
		keep = append(keep, j)
	}
	clear(x.jobs[len(keep):])
	x.jobs = keep
}

type dhJobs struct {
	mu sync.Mutex
	m  map[string]*dhBoard // by server session
}

// get returns the board of a server session, a new one if create is set;
// boards unused for an hour are dropped.
func (d *dhJobs) get(owner string, create bool) *dhBoard {
	d.mu.Lock()
	defer d.mu.Unlock()
	for id, x := range d.m {
		x.mu.Lock()
		idle := time.Since(x.used) > dhIdle
		x.mu.Unlock()
		if idle {
			x.remove("")
			delete(d.m, id)
		}
	}
	x := d.m[owner]
	if x == nil && create {
		x = &dhBoard{}
		d.m[owner] = x
	}
	if x != nil {
		x.mu.Lock()
		x.used = time.Now()
		x.mu.Unlock()
	}
	return x
}

// end drops a server session's board when the session ends.
func (d *dhJobs) end(owner string) {
	d.mu.Lock()
	x := d.m[owner]
	delete(d.m, owner)
	d.mu.Unlock()
	if x != nil {
		x.remove("")
	}
}

// toolBase is where the tools are served for a request: "/" outside a
// database, else the database's path, so that it stays in the sidebar.
func toolBase(r *http.Request) string {
	if name := r.PathValue("name"); name != "" {
		return dbPath(name)
	}
	return "/"
}

// dhCard is one card of the board.
type dhCard struct {
	ID        string
	Bits      int
	Running   bool
	Failed    string
	Tried     int64
	Elapsed   string
	Generator string
	SHA256    string // of the DER
	File      string
}

func dhCardOf(j *dhJob) dhCard {
	done, res, err, ended := j.state()
	end := time.Now()
	if done {
		end = ended
	}
	c := dhCard{ID: j.ID, Bits: j.Bits, Running: !done, Tried: j.Tried.Load(),
		Elapsed: end.Sub(j.Started).Truncate(time.Second).String(), File: "dh" + strconv.Itoa(j.Bits) + ".pem"}
	if err != nil {
		c.Failed = err.Error()
	}
	if done && err == nil {
		if b, _ := pem.Decode(res); b != nil {
			sum := sha256.Sum256(b.Bytes)
			c.SHA256 = fmt.Sprintf("% X", sum[:])
			var p struct{ P, G *big.Int }
			if _, err := asn1.Unmarshal(b.Bytes, &p); err == nil && p.G != nil {
				c.Generator = p.G.String()
			}
		}
	}
	return c
}

type dhBoardView struct {
	Cards   []dhCard
	Running bool
}

func dhViewOf(x *dhBoard) *dhBoardView {
	v := &dhBoardView{}
	if x == nil {
		return v
	}
	x.mu.Lock()
	jobs := append([]*dhJob(nil), x.jobs...)
	x.mu.Unlock()
	for _, j := range jobs {
		c := dhCardOf(j)
		v.Running = v.Running || c.Running
		v.Cards = append(v.Cards, c)
	}
	return v
}

// dhPage shows the board; ?part=board is the board alone (htmx polls it
// while a job runs) and ?dialog=create opens the overlay.
func (s *Server) dhPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	p := &page{Title: "dh.heading", Data: map[string]any{"Board": dhViewOf(s.dh.get(serverSession(r).ID, false)),
		"Min": pki.DHMinBits, "Max": pki.DHMaxBits, "Base": toolBase(r), "CreateOpen": q.Get("dialog") == "create"}}
	switch e := q.Get("error"); e {
	case "dh.error.bits", "dh.error.busy":
		p.Error = e
		if e == "dh.error.busy" {
			p.ErrorArg = strconv.Itoa(dhMaxRunning)
		}
	}
	if q.Get("part") == "board" {
		// a refresh of the board: the cards that are there already do not
		// fade in again
		p.Data["fragment"], p.Data["Refresh"] = "dhboard", true
	}
	s.render(w, r, http.StatusOK, "dh", p)
}

// dhStart starts a generation. Its id is the popup's activity id, so that
// the popup can ask for the job's state before the answer arrives.
func (s *Server) dhStart(w http.ResponseWriter, r *http.Request) {
	base := toolBase(r)
	bits, err := strconv.Atoi(r.PostFormValue("bits"))
	if err != nil || bits < pki.DHMinBits || bits > pki.DHMaxBits {
		http.Redirect(w, r, base+"dh?dialog=create&error=dh.error.bits", http.StatusSeeOther)
		return
	}
	x := s.dh.get(serverSession(r).ID, true)
	id := activityOf(r)
	if id == "" || x.find(id) != nil {
		id = auth.NewID()
	}
	ctx, cancel := context.WithCancel(context.Background())
	j := &dhJob{ID: id, Bits: bits, Started: time.Now(), cancel: cancel}
	x.mu.Lock()
	running := 0
	for _, o := range x.jobs {
		if o.running() {
			running++
		}
	}
	if running >= dhMaxRunning {
		x.mu.Unlock()
		cancel()
		http.Redirect(w, r, base+"dh?error=dh.error.busy", http.StatusSeeOther)
		return
	}
	x.jobs = append([]*dhJob{j}, x.jobs...)
	// past the limit, the oldest finished cards go
	for i := len(x.jobs) - 1; i >= 0 && len(x.jobs) > dhMaxCards; i-- {
		if !x.jobs[i].running() {
			x.jobs = append(x.jobs[:i], x.jobs[i+1:]...)
		}
	}
	x.mu.Unlock()
	s.log.Info("DH parameter generation started", "bits", bits, "ip", clientIP(r))
	go func() {
		res, err := pki.GenerateDHParams(ctx, bits, &j.Tried)
		j.mu.Lock()
		j.done, j.result, j.err, j.ended = true, res, err, time.Now()
		j.mu.Unlock()
		cancel()
	}()
	http.Redirect(w, r, base+"dh", http.StatusSeeOther)
}

// dhRemove cancels and drops one job (or, for dh/clear, all of them).
func (s *Server) dhRemove(w http.ResponseWriter, r *http.Request) {
	if x := s.dh.get(serverSession(r).ID, false); x != nil {
		x.remove(r.PathValue("id"))
	}
	if isHTMX(r) {
		s.dhPage(w, withPart(r, "board"))
		return
	}
	http.Redirect(w, r, toolBase(r)+"dh", http.StatusSeeOther)
}

// withPart is r as a GET of the page with ?part=.
func withPart(r *http.Request, part string) *http.Request {
	r2 := r.Clone(r.Context())
	r2.Method = http.MethodGet
	u := *r.URL
	u.RawQuery = "part=" + part
	r2.URL = &u
	return r2
}

func (s *Server) dhJobOf(r *http.Request) *dhJob {
	x := s.dh.get(serverSession(r).ID, false)
	if x == nil {
		return nil
	}
	return x.find(r.PathValue("id"))
}

func (s *Server) dhDownload(w http.ResponseWriter, r *http.Request) {
	j := s.dhJobOf(r)
	if j == nil {
		http.NotFound(w, r)
		return
	}
	done, res, err, _ := j.state()
	if !done || err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": "dh" + strconv.Itoa(j.Bits) + ".pem"}))
	w.Write(res)
}

// dhStatusJSON answers the popup of a running generation (app.js polls it
// while the job runs): its state ("running", "success", "error", or
// "none" once the job is gone) with the text to show.
func (s *Server) dhStatusJSON(w http.ResponseWriter, r *http.Request) {
	out := map[string]string{"state": "none"}
	if j := s.dhJobOf(r); j != nil {
		c := dhCardOf(j)
		pr := s.printer(r)
		bits := strconv.Itoa(c.Bits)
		switch {
		case c.Failed != "":
			out = map[string]string{"state": "error", "msg": pr.T("dh.failed", c.Failed)}
		case !c.Running:
			out = map[string]string{"state": "success", "msg": pr.T("dh.done", bits, c.Elapsed),
				"link": toolBase(r) + "dh/" + c.ID + "/download", "linkText": pr.T("dh.download")}
		default:
			out = map[string]string{"state": "running", "msg": pr.T("dh.running", bits, c.Elapsed, c.Tried)}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}
