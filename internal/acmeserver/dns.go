package acmeserver

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/mailsvb/openkca/internal/acme"
	"github.com/mailsvb/openkca/internal/db"
)

const (
	// persistTimeout is how long a new order waits for the records of
	// dns-persist-01 that may be there already.
	persistTimeout = 5 * time.Second
	maxLookups     = 8 // of them at the same time
)

// accountURL is the address of the signer's account, as the client knows it.
func (q *request) accountURL() string { return q.url("acct", q.account.UUID) }

func (q *request) checker() *acme.Checker {
	k := acme.NewChecker(q.cfg)
	k.Dial = q.h.dial
	return k
}

// room refuses a client with too many open orders before anything is looked
// up for it; storing the order checks it again.
func (q *request) room() error {
	if q.cfg.MaxOrders <= 0 {
		return nil
	}
	n, err := q.acme().OpenOrders(q.Context(), q.account.ID)
	if err == nil && n >= q.cfg.MaxOrders {
		err = openLimit()
	}
	return err
}

// persisted proves those of the new authorizations at once whose
// dns-persist-01 record is there already (draft-ietf-acme-dns-persist-04,
// 4.4), so that a client need not know that challenge. It returns when the
// first of these records ends, zero for never.
func (q *request) persisted(l []*db.ACMEAuthorization) (until time.Time) {
	ctx, cancel := context.WithTimeout(q.Context(), persistTimeout)
	defer cancel()
	k, now := q.checker(), q.h.now()
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, maxLookups)
	for _, z := range l {
		i := slices.IndexFunc(z.Challenges, func(c *db.ACMEChallenge) bool { return c.Type == acme.DNSPersist01 })
		if z.ID != 0 || i < 0 {
			continue
		}
		c := z.Challenges[i]
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			steps, end, err := k.CheckPersist(ctx, acme.Persist{Name: z.Name, Wildcard: z.Wildcard, AccountURL: q.accountURL(),
				Thumbprint: q.account.Thumbprint, Issuers: q.cfg.Names}, now)
			try := db.ACMETry{At: now.UTC().Truncate(time.Second), Steps: steps, Result: "ok"}
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err != nil:
				try.Result = err.Error()
			case !end.IsZero() && end.Before(now.Add(minProof)):
				try.Result = "the record ends too soon for a new order"
			default:
				c.Status, c.Validated = db.ACMEValid, now
				if !end.IsZero() && (until.IsZero() || end.Before(until)) {
					until = end
				}
			}
			c.Tries = []db.ACMETry{try}
		})
	}
	wg.Wait()
	return until
}

// answerPersist reads what a client answers a dns-persist-01 challenge with:
// nothing, or the domain above the name whose record proves it. The checks
// then use the account's address as the client knows it.
func (q *request) answerPersist(z *db.ACMEAuthorization, c *db.ACMEChallenge, ancestor *string) error {
	if c.Type != acme.DNSPersist01 {
		if ancestor != nil {
			return malformed("only dns-persist-01 has an ancestorDomain")
		}
		return nil
	}
	if c.Status != db.ACMEPending && c.Status != db.ACMEProcessing {
		return nil
	}
	a := ""
	if ancestor != nil {
		a = *ancestor
		switch typ, why := acme.CheckAncestor(z.Name, a); typ {
		case "":
		case "unauthorized":
			return unauthorized("%s", why)
		default:
			return malformed("%s", why)
		}
	}
	ok, err := q.store.SetACMEPersist(q.Context(), c.ID, q.accountURL(), a)
	if err == nil && !ok {
		// It is decided meanwhile, or this is another choice.
		if z, err = q.acme().AuthorizationByID(q.Context(), z.ID); err != nil || z == nil || z.Status != db.ACMEPending {
			return err
		}
		return malformed("the challenge was answered with another ancestorDomain before")
	}
	return err
}

// checkCAA looks up whether the domains of an order's names allow this CA,
// right before it issues (RFC 8659, 4), and records what it found. A refused
// order stays ready: the records can be corrected.
func (q *request) checkCAA(o *db.ACMEOrder) error {
	if !q.cfg.CAA {
		return nil
	}
	var names []acme.CAAName
	for _, z := range o.Authorizations {
		n := z.Name
		if z.Wildcard {
			n.Value = "*." + n.Value
		}
		names = append(names, acme.CAAName{Name: n, Method: z.Method})
	}
	at := q.h.now()
	steps, err := q.checker().CheckCAA(q.Context(), names, q.cfg.Names, q.accountURL())
	if q.Context().Err() != nil {
		return q.Context().Err()
	}
	try := db.ACMETry{At: at.UTC().Truncate(time.Second), Steps: steps, Result: "ok"}
	if err != nil {
		try.Result = err.Error()
	}
	if err := q.store.RecordACMECAA(q.Context(), o, try); err != nil {
		return err
	}
	if err == nil {
		return nil
	}
	q.h.opt.Log.Info("ACME order refused by CAA", "db", q.bg.Name, "label", q.c.Label, "order", o.UUID, "reason", try.Result)
	var ce *acme.CheckError
	if errors.As(err, &ce) {
		return fail(http.StatusForbidden, ce.Type, "%s", ce.Detail)
	}
	return err
}
