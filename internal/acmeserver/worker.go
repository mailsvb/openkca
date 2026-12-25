package acmeserver

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/mailsvb/openkca/internal/acme"
	"github.com/mailsvb/openkca/internal/background"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/store"
)

const (
	maxChecks     = 8           // at the same time
	tickInterval  = time.Minute // looks for waiting checks and expired orders
	cleanInterval = time.Hour   // cleans up old orders and certificates
	maxRetryDelay = 30 * time.Second
	maxTriesKept  = 50 // per challenge
)

// retryDelay is how long to wait after the n-th failed check: 2, 4, 8, ...
// seconds.
func retryDelay(n int) time.Duration {
	return min(time.Duration(1)<<min(n, 10)*time.Second, maxRetryDelay)
}

// checks runs the challenge checks. Which ones are due is in the
// databases, so they go on after a restart.
type checks struct {
	h     *Handler
	slots chan struct{}
	wg    sync.WaitGroup

	mu      sync.Mutex
	running map[checkID]bool
}

type checkID struct {
	db *background.Database
	id int64
}

// Run checks the challenges clients asked to have checked, ends orders
// whose time is up and cleans up, until ctx ends.
func (h *Handler) Run(ctx context.Context) {
	k := &checks{h: h, slots: make(chan struct{}, maxChecks), running: map[checkID]bool{}}
	defer k.wg.Wait()
	t := time.NewTicker(tickInterval)
	defer t.Stop()
	var cleaned time.Time
	h.expire(ctx)
	h.resume(ctx)
	for {
		if now := time.Now(); now.Sub(cleaned) >= cleanInterval {
			cleaned = now
			h.clean(ctx)
		}
		k.start(ctx)
		select {
		case <-ctx.Done():
			return
		case <-h.wake:
		case <-t.C:
			h.expire(ctx)
		}
	}
}

// each calls fn for every database with ACME connectors.
func (h *Handler) each(ctx context.Context, fn func(d *background.Database, l []*db.Connector) error) {
	for _, d := range h.opt.Background.Databases() {
		snap, err := d.Handle.Snapshot(ctx)
		if err == nil {
			var l []*db.Connector
			for _, c := range snap.Connectors {
				if c.Type == db.ConnectorACME {
					l = append(l, c)
				}
			}
			if len(l) == 0 {
				continue
			}
			err = fn(d, l)
		}
		if err != nil && ctx.Err() == nil {
			h.opt.Log.Error("ACME background work failed", "db", d.Name, "err", err)
		}
	}
}

// resume sets the timers for checks that waited for their next try when
// OpenKCA stopped.
func (h *Handler) resume(ctx context.Context) {
	h.each(ctx, func(d *background.Database, _ []*db.Connector) error {
		next, err := d.Handle.DB.ACME().NextChallenge(ctx)
		if wait := time.Until(next); wait > 0 {
			time.AfterFunc(wait, h.wakeUp)
		}
		return err
	})
}

func (h *Handler) expire(ctx context.Context) {
	h.each(ctx, func(d *background.Database, _ []*db.Connector) error {
		n, err := d.Handle.ExpireACMEOrders(ctx)
		if n > 0 {
			h.opt.Log.Info("ACME orders expired", "db", d.Name, "orders", n)
		}
		return err
	})
}

func (h *Handler) clean(ctx context.Context) {
	h.each(ctx, func(d *background.Database, l []*db.Connector) error {
		for _, c := range l {
			cfg, err := acme.Parse([]byte(c.Config))
			if err != nil || cfg.CleanOrders <= 0 && cfg.CleanCerts <= 0 {
				continue
			}
			orders, certs, err := d.Handle.CleanACME(ctx, c, cfg.CleanOrders, cfg.CleanCerts)
			if err != nil {
				return err
			}
			if orders+certs > 0 {
				h.opt.Log.Info("ACME clean-up", "db", d.Name, "label", c.Label, "orders_deleted", orders, "certificates_trashed", certs)
			}
		}
		return nil
	})
}

// start starts the checks that are due, as far as there are free slots.
func (k *checks) start(ctx context.Context) {
	k.h.each(ctx, func(d *background.Database, _ []*db.Connector) error {
		due, err := d.Handle.DB.ACME().DueChallenges(ctx, time.Now(), 4*maxChecks)
		if err != nil {
			return err
		}
		for _, c := range due {
			id := checkID{d, c.ChallengeID}
			k.mu.Lock()
			busy := k.running[id]
			k.mu.Unlock()
			if busy {
				continue
			}
			select {
			case k.slots <- struct{}{}:
			default:
				return nil // the next one to finish wakes Run
			}
			k.mu.Lock()
			k.running[id] = true
			k.mu.Unlock()
			k.wg.Go(func() {
				err := k.check(ctx, d, c)
				k.mu.Lock()
				delete(k.running, id)
				k.mu.Unlock()
				<-k.slots
				k.h.wakeUp()
				if err != nil && ctx.Err() == nil {
					k.h.opt.Log.Error("ACME check failed", "db", d.Name, "err", err)
				}
			})
		}
		return nil
	})
}

// check runs one check and stores what came of it.
func (k *checks) check(ctx context.Context, d *background.Database, due db.ACMEDue) error {
	o, err := d.Handle.DB.ACME().OrderByID(ctx, due.OrderID)
	if err != nil || o == nil {
		return err
	}
	var z *db.ACMEAuthorization
	var c *db.ACMEChallenge
	for _, a := range o.Authorizations {
		for _, x := range a.Challenges {
			if x.ID == due.ChallengeID {
				z, c = a, x
			}
		}
	}
	snap, err := d.Handle.Snapshot(ctx)
	if err != nil {
		return err
	}
	conn := snap.Connector(due.ConnectorID)
	if c == nil || conn == nil || c.Status != db.ACMEProcessing {
		return nil
	}
	cfg, err := acme.Parse([]byte(conn.Config))
	if err != nil {
		return err
	}
	checker := acme.NewChecker(cfg)
	checker.Dial = k.h.dial
	at := time.Now()
	steps, err := checker.Check(ctx, c.Type, z.Name, c.Token, due.Thumbprint)
	if ctx.Err() != nil {
		return nil // OpenKCA stops: the check is due again after the restart
	}
	try := db.ACMETry{At: at.UTC().Truncate(time.Second), Steps: steps, Result: "ok"}
	now := time.Now()
	c.NextTry = time.Time{}
	if err == nil {
		c.Status, c.Validated, c.Error = db.ACMEValid, now, nil
	} else {
		try.Result = err.Error()
		c.Error = &db.ACMEProblem{Type: store.ACMEErrPrefix + "serverInternal", Detail: err.Error(), Status: 403}
		var ce *acme.CheckError
		if errors.As(err, &ce) {
			c.Error.Type = store.ACMEErrPrefix + ce.Type
		}
		delay := k.h.retry(len(c.Tries) + 1)
		if next := now.Add(delay); next.After(c.Started.Add(time.Duration(cfg.RetrySeconds) * time.Second)) {
			c.Status = db.ACMEInvalid
		} else {
			c.NextTry = next
			time.AfterFunc(delay, k.h.wakeUp)
		}
	}
	c.Tries = append(c.Tries, try)
	if n := len(c.Tries); n > maxTriesKept {
		c.Tries = c.Tries[n-maxTriesKept:]
	}
	k.h.opt.Log.Info("ACME challenge checked", "db", d.Name, "label", conn.Label, "type", c.Type, "name", z.Name.Value,
		"status", c.Status, "result", try.Result)
	return d.Handle.RecordACMETry(ctx, o, z, c)
}
