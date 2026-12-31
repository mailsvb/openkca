package acmeserver

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/mailsvb/openkca/internal/acme"
	"github.com/mailsvb/openkca/internal/background"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/store"
)

const (
	maxChecks     = 8           // at the same time
	maxPerAccount = 4           // of them for one account
	tickInterval  = time.Minute // looks for waiting checks and expired orders
	cleanInterval = time.Hour   // cleans up old orders and certificates
	tryPause      = 2 * time.Second
)

// timing is when a failing check is repeated: in rounds that last for
// round, with a pause between the tries, and recheck between two rounds.
type timing struct{ pause, round, recheck time.Duration }

func timingOf(cfg acme.Config) timing {
	return timing{tryPause, time.Duration(cfg.RetrySeconds) * time.Second, time.Duration(cfg.RecheckSeconds) * time.Second}
}

// checks runs the challenge checks. Which ones are due is in the
// databases, so they go on after a restart.
type checks struct {
	h     *Handler
	slots chan struct{}
	wg    sync.WaitGroup

	mu       sync.Mutex
	running  map[checkID]bool
	accounts map[checkID]int // how many checks of an account run
}

// checkID is a challenge or an account of a database.
type checkID struct {
	db *background.Database
	id int64
}

// take has a check run unless it does already or its account has enough of
// them; free is false when there is no slot for it.
func (k *checks) take(c, account checkID) (ok, free bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.running[c] || k.accounts[account] >= maxPerAccount {
		return false, true
	}
	select {
	case k.slots <- struct{}{}:
	default:
		return false, false
	}
	k.running[c] = true
	k.accounts[account]++
	return true, true
}

func (k *checks) done(c, account checkID) {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.running, c)
	if k.accounts[account]--; k.accounts[account] == 0 {
		delete(k.accounts, account)
	}
	<-k.slots
}

// Run checks the challenges clients asked to have checked, ends orders
// whose time is up and cleans up, until ctx ends.
func (h *Handler) Run(ctx context.Context) {
	k := &checks{h: h, slots: make(chan struct{}, maxChecks), running: map[checkID]bool{},
		accounts: map[checkID]int{}}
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
			if orders+certs > 0 {
				h.opt.Log.Info("ACME clean-up", "db", d.Name, "label", c.Label, "orders_deleted", orders, "certificates_trashed", certs)
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
}

// start starts the checks that are due, as far as there are free slots.
func (k *checks) start(ctx context.Context) {
	k.h.each(ctx, func(d *background.Database, _ []*db.Connector) error {
		due, err := d.Handle.DB.ACME().DueChallenges(ctx, time.Now(), maxPerAccount, 4*maxChecks)
		if err != nil {
			return err
		}
		for _, c := range due {
			id, account := checkID{d, c.ChallengeID}, checkID{d, c.AccountID}
			if ok, free := k.take(id, account); !free {
				return nil // the next one to finish wakes Run
			} else if !ok {
				continue
			}
			k.wg.Go(func() {
				err := k.check(ctx, d, c)
				k.done(id, account)
				k.h.wakeUp()
				if err != nil && ctx.Err() == nil {
					k.h.opt.Log.Error("ACME check failed", "db", d.Name, "err", err)
				}
			})
		}
		return nil
	})
}

// check runs one check and stores what came of it. A failed one is
// repeated for as long as the authorization is open: what the client has
// not set up yet, or a server that does not answer, may be there later.
func (k *checks) check(ctx context.Context, d *background.Database, due db.ACMEDue) error {
	z, err := d.Handle.DB.ACME().AuthorizationByID(ctx, due.AuthzID)
	if err != nil || z == nil {
		return err
	}
	i := slices.IndexFunc(z.Challenges, func(c *db.ACMEChallenge) bool { return c.ID == due.ChallengeID })
	if i < 0 {
		return nil
	}
	c := z.Challenges[i]
	snap, err := d.Handle.Snapshot(ctx)
	if err != nil {
		return err
	}
	conn := snap.Connector(due.ConnectorID)
	if conn == nil || c.Status != db.ACMEProcessing {
		return nil
	}
	cfg, err := acme.Parse([]byte(conn.Config))
	if err != nil {
		return err
	}
	checker := acme.NewChecker(cfg)
	checker.Dial = k.h.dial
	at := time.Now()
	var steps []string
	var until time.Time
	if c.Type == acme.DNSPersist01 {
		steps, until, err = checker.CheckPersist(ctx, acme.Persist{Name: z.Name, Wildcard: z.Wildcard, Ancestor: c.Ancestor,
			AccountURL: c.AccountURL, Thumbprint: due.Thumbprint, Issuers: cfg.Names}, at)
	} else {
		steps, err = checker.Check(ctx, c.Type, z.Name, c.Token, due.Thumbprint)
	}
	if ctx.Err() != nil {
		return nil // OpenKCA stops: the check is due again after the restart
	}
	try := db.ACMETry{At: at.UTC().Truncate(time.Second), Steps: steps, Result: "ok"}
	now := time.Now()
	c.NextTry = time.Time{}
	if err == nil {
		c.Status, c.Validated, c.Error = db.ACMEValid, now, nil
		if z.Advance() {
			z.Expires = now.Add(time.Duration(cfg.ProofHours) * time.Hour)
		}
		if !until.IsZero() && until.Before(z.Expires) {
			z.Expires = until
		}
	} else {
		try.Result = err.Error()
		c.Error = &db.ACMEProblem{Type: store.ACMEErrPrefix + "serverInternal", Detail: err.Error(), Status: 403}
		var ce *acme.CheckError
		if errors.As(err, &ce) {
			c.Error.Type = store.ACMEErrPrefix + ce.Type
		}
		w := k.h.timing(cfg)
		// OpenKCA may have stopped in the middle of an earlier round.
		if c.Round.IsZero() || at.After(c.Round.Add(w.round+w.recheck)) {
			c.Round = at
		}
		delay := w.pause
		if now.Add(delay).After(c.Round.Add(w.round)) {
			c.Round, delay = time.Time{}, w.recheck
		}
		c.NextTry = now.Add(delay)
		time.AfterFunc(delay, k.h.wakeUp)
	}
	c.Tries = append(c.Tries, try)
	if n := len(c.Tries); n > db.MaxACMETries {
		c.Tries = c.Tries[n-db.MaxACMETries:]
	}
	k.h.opt.Log.Info("ACME challenge checked", "db", d.Name, "label", conn.Label, "type", c.Type, "name", z.Name.Value,
		"status", c.Status, "result", try.Result)
	return d.Handle.RecordACMETry(ctx, z, c)
}
