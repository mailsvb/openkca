package store

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/tmpl"
	"github.com/mailsvb/openkca/internal/vault"
)

type acmeFixture struct {
	t    *testing.T
	h    *Handle
	kr   *vault.Keyring
	c    *db.Connector
	root int64
}

func newACME(t *testing.T) *acmeFixture {
	t.Helper()
	ctx := context.Background()
	s := copyFixtures(t)
	if err := s.Create(ctx, "acme", testPassword, testKDF); err != nil {
		t.Fatal(err)
	}
	h, _ := load(t, s, "acme")
	f := &acmeFixture{t: t, h: h, kr: krOf(t, h)}
	var err error
	if f.root, err = h.Issue(ctx, params("Root", 0), f.kr); err != nil {
		t.Fatal(err)
	}
	f.c = &db.Connector{Type: db.ConnectorACME, Name: "Web", Label: "web", Profiles: []db.ACMEProfile{{Name: "default", Default: true, CAID: f.root, Validity: tmpl.Validity{N: 90}}}, Enabled: true, Config: "{}"}
	if err := h.SaveConnector(ctx, f.c, ""); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *acmeFixture) account(thumb string) *db.ACMEAccount {
	f.t.Helper()
	a, created, err := f.h.CreateACMEAccount(context.Background(), f.c, &db.ACMEAccount{JWK: "{}", Thumbprint: thumb,
		Contacts: []string{"mailto:a@example.com"}})
	if err != nil || !created {
		f.t.Fatalf("account: %v %v", created, err)
	}
	return a
}

func (f *acmeFixture) order(a *db.ACMEAccount, names ...string) *db.ACMEOrder {
	f.t.Helper()
	o := &db.ACMEOrder{ConnectorID: f.c.ID, AccountID: a.ID, Expires: time.Now().Add(time.Hour)}
	for _, n := range names {
		o.Names = append(o.Names, db.ACMEName{Type: "dns", Value: n})
		o.Authorizations = append(o.Authorizations, &db.ACMEAuthorization{Name: db.ACMEName{Type: "dns", Value: n},
			Challenges: []*db.ACMEChallenge{{Type: "http-01", Token: "t"}, {Type: "dns-01", Token: "t"}}})
	}
	if err := f.h.CreateACMEOrder(context.Background(), o, 0); err != nil {
		f.t.Fatal(err)
	}
	return o
}

func (f *acmeFixture) reload(o *db.ACMEOrder) *db.ACMEOrder {
	f.t.Helper()
	got, err := f.h.DB.ACME().OrderByID(context.Background(), o.ID)
	if err != nil {
		f.t.Fatal(err)
	}
	return got
}

// issue signs a certificate for the order.
func (f *acmeFixture) issue(o *db.ACMEOrder, notAfter time.Time) (int64, error) {
	key, err := pki.GenerateKey(pki.KeySpec{Type: "EC", Curve: "P-256"})
	if err != nil {
		return 0, err
	}
	csr, err := pki.CreateRequest([]byte{0x30, 0}, nil, key, "sha256")
	if err != nil {
		return 0, err
	}
	id, _, err := f.h.IssueCSR(context.Background(), CSRIssue{Name: "c", CSR: csr, Ext: pki.ExtSpec{CA: 2, SubAltName: "DNS:" + o.Names[0].Value},
		SignerID: f.root, NotBefore: time.Now().AddDate(-1, 0, 0), NotAfter: notAfter, ConnectorID: f.c.ID, Action: "acme.issue",
		Stored: FinishACMEOrder(o)}, f.kr)
	return id, err
}

func (f *acmeFixture) exec(query string, args ...any) {
	f.t.Helper()
	if _, err := f.h.DB.SQL.Exec(query, args...); err != nil {
		f.t.Fatal(err)
	}
}

func (f *acmeFixture) count(query string, args ...any) (n int) {
	f.t.Helper()
	if err := f.h.DB.SQL.QueryRow(query, args...).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

func TestACMEAccounts(t *testing.T) {
	ctx := context.Background()
	f := newACME(t)
	a := f.account("one")
	again, created, err := f.h.CreateACMEAccount(ctx, f.c, &db.ACMEAccount{JWK: "{}", Thumbprint: "one"})
	if err != nil || created || again.UUID != a.UUID || len(again.Contacts) != 1 {
		t.Fatalf("same key: %+v %v %v", again, created, err)
	}
	f.account("two")
	if err := f.h.ChangeACMEKey(ctx, f.c, a, "{}", "two"); !errors.Is(err, db.ErrACMEKeyInUse) {
		t.Errorf("key of another account: %v", err)
	}
	if err := f.h.ChangeACMEKey(ctx, f.c, a, `{"k":1}`, "three"); err != nil {
		t.Fatal(err)
	}
	// The key it was read with has been replaced.
	if err := f.h.ChangeACMEKey(ctx, f.c, a, "{}", "four"); !errors.Is(err, ErrACMEState) {
		t.Errorf("stale key change: %v", err)
	}

	o := f.order(a, "a.internal")
	if err := f.h.DisableACMEAccount(ctx, f.c, a); err != nil {
		t.Fatal(err)
	}
	if got := f.reload(o); got.Status != db.ACMEInvalid || got.Error == nil || got.Authorizations[0].Status != db.ACMEDeactivated {
		t.Errorf("order of a disabled account: %+v", got)
	}
	if err := f.h.SetACMEContacts(ctx, a, nil); !errors.Is(err, ErrACMEState) {
		t.Errorf("disabled account changed: %v", err)
	}
	if err := f.h.EnableACMEAccount(ctx, f.c, a); err != nil {
		t.Fatal(err)
	}
	if err := f.h.DeactivateACMEAccount(ctx, f.c, a); err != nil {
		t.Fatal(err)
	}
	if err := f.h.EnableACMEAccount(ctx, f.c, a); !errors.Is(err, ErrACMEState) {
		t.Errorf("deactivated account enabled: %v", err)
	}
	// The connector takes its ACME data along.
	if err := f.h.DeleteConnector(ctx, f.c.ID); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"acme_accounts", "acme_orders", "acme_authorizations", "acme_challenges"} {
		if n := f.count("SELECT COUNT(*) FROM " + table); n != 0 {
			t.Errorf("%d rows left in %s", n, table)
		}
	}
}

func TestACMEBindingKeys(t *testing.T) {
	ctx := context.Background()
	f := newACME(t)
	k, secret, err := f.h.CreateEABKey(ctx, f.c, "web server", db.EABOptions{MaxAccounts: 1}, f.kr)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := f.h.DB.ACME().EABKey(ctx, f.c.ID, k.UUID)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := OpenEABKey(stored, f.kr); err != nil || string(got) != string(secret) {
		t.Fatalf("open: %v", err)
	}
	moved := *stored
	moved.UUID = "00000000-0000-7000-8000-000000000001"
	if _, err := OpenEABKey(&moved, f.kr); err == nil {
		t.Error("the secret opens for another key ID")
	}

	// One key, many clients at once: exactly one account.
	var wg sync.WaitGroup
	var mu sync.Mutex
	made, used := 0, 0
	for i := range 8 {
		wg.Go(func() {
			_, created, err := f.h.CreateACMEAccount(ctx, f.c, &db.ACMEAccount{JWK: "{}", Thumbprint: fmt.Sprint("race", i),
				EABKeyID: stored.ID, Binding: "{}"})
			mu.Lock()
			defer mu.Unlock()
			if err == nil && created {
				made++
			} else if errors.Is(err, ErrEABUsed) {
				used++
			}
		})
	}
	wg.Wait()
	if made != 1 || used != 7 {
		t.Errorf("%d accounts, %d refused", made, used)
	}
	stored, _ = f.h.DB.ACME().EABKey(ctx, f.c.ID, k.UUID)
	if stored.Secret != nil || stored.Used.IsZero() || stored.Accounts != 1 {
		t.Errorf("used key: %+v", stored)
	}

	// An account made without a binding gets one later.
	a := f.account("late")
	k2, _, err := f.h.CreateEABKey(ctx, f.c, "late", db.EABOptions{MaxAccounts: 1}, f.kr)
	if err != nil {
		t.Fatal(err)
	}
	b, created, err := f.h.CreateACMEAccount(ctx, f.c, &db.ACMEAccount{JWK: "{}", Thumbprint: "late", EABKeyID: k2.ID, Binding: "{b}"})
	if err != nil || created || b.UUID != a.UUID || b.Binding != "{b}" || b.EABName != "late" {
		t.Errorf("bound later: %+v %v %v", b, created, err)
	}

	// A new data key re-seals the unused ones.
	k3, secret3, err := f.h.CreateEABKey(ctx, f.c, "unused", db.EABOptions{MaxAccounts: 1}, f.kr)
	if err != nil {
		t.Fatal(err)
	}
	nk, err := f.h.ReplaceDataKey(ctx, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer nk.Wipe()
	stored, _ = f.h.DB.ACME().EABKey(ctx, f.c.ID, k3.UUID)
	if got, err := OpenEABKey(stored, nk); err != nil || string(got) != string(secret3) {
		t.Errorf("after a new data key: %v", err)
	}
	if _, err := OpenEABKey(stored, f.kr); err == nil {
		t.Error("the old data key still opens the binding key")
	}
}

func TestACMEOrders(t *testing.T) {
	ctx := context.Background()
	f := newACME(t)
	a := f.account("one")
	try := func(o *db.ACMEOrder, z, c int, status string) {
		t.Helper()
		ch := o.Authorizations[z].Challenges[c]
		ch.Status = status
		ch.Tries = append(ch.Tries, db.ACMETry{At: time.Now(), Result: "ok"})
		if status == db.ACMEValid {
			ch.Validated = time.Now()
		} else {
			ch.Error = &db.ACMEProblem{Type: ACMEErrPrefix + "dns", Detail: "no record"}
		}
		if err := f.h.RecordACMETry(ctx, o.Authorizations[z], ch); err != nil {
			t.Fatal(err)
		}
	}

	// Two names: ready once both are proven.
	o := f.order(a, "a.internal", "b.internal")
	for i, z := range o.Authorizations {
		if ok, err := f.h.StartACMEChallenge(ctx, z.Challenges[i].ID); err != nil || !ok {
			t.Fatalf("start: %v %v", ok, err)
		}
		if ok, _ := f.h.StartACMEChallenge(ctx, z.Challenges[i].ID); ok {
			t.Error("a running challenge started again")
		}
	}
	if due, err := f.h.DB.ACME().DueChallenges(ctx, time.Now(), 4, 10); err != nil || len(due) != 2 || due[0].Thumbprint != "one" {
		t.Errorf("due: %+v %v", due, err)
	}
	try(o, 0, 0, db.ACMEValid)
	if got := f.reload(o); got.Status != db.ACMEPending || got.Authorizations[0].Method != "http-01" {
		t.Errorf("after one of two: %+v", got)
	}
	if _, err := f.issue(o, time.Now().AddDate(0, 3, 0)); !errors.Is(err, ErrACMEState) {
		t.Errorf("pending order issued: %v", err)
	}
	try(o, 1, 1, db.ACMEValid)
	if got := f.reload(o); got.Status != db.ACMEReady || len(got.Authorizations[1].Challenges[1].Tries) != 1 {
		t.Errorf("after both: %+v", got)
	}

	// Finalized many times at once: one certificate.
	var wg sync.WaitGroup
	var mu sync.Mutex
	done, refused := 0, 0
	for range 6 {
		wg.Go(func() {
			_, err := f.issue(o, time.Now().AddDate(0, 3, 0))
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				done++
			} else if errors.Is(err, ErrACMEState) {
				refused++
			} else {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := f.count("SELECT COUNT(*) FROM certs WHERE connector=?", f.c.ID); done != 1 || refused != 5 || n != 1 {
		t.Errorf("%d issued, %d refused, %d stored", done, refused, n)
	}
	if got := f.reload(o); got.Status != db.ACMEValid || got.CertID == 0 || got.Serial == "" || got.CertExpires.IsZero() {
		t.Errorf("finished order: %+v", got)
	}

	// A failing challenge leaves the order open; between two rounds of tries
	// it can be started again.
	o = f.order(a, "a.internal", "b.internal")
	ch := o.Authorizations[0].Challenges[0]
	f.h.StartACMEChallenge(ctx, ch.ID)
	ch.NextTry = time.Now().Add(time.Hour)
	try(o, 0, 0, db.ACMEProcessing)
	got := f.reload(o)
	if c := got.Authorizations[0].Challenges[0]; got.Status != db.ACMEPending || got.Error != nil || c.Error == nil ||
		c.Error.Detail != "no record" || !c.Round.IsZero() || c.NextTry.IsZero() {
		t.Errorf("failing order: %+v, challenge %+v", got, c)
	}
	if ok, err := f.h.StartACMEChallenge(ctx, ch.ID); err != nil || !ok {
		t.Errorf("next round: %v %v", ok, err)
	}
	if c := f.reload(o).Authorizations[0].Challenges[0]; c.Round.IsZero() || time.Until(c.NextTry) > 0 {
		t.Errorf("next round: %+v", c)
	}
	if ok, _ := f.h.StartACMEChallenge(ctx, ch.ID); ok {
		t.Error("a running round started again")
	}
	if err := f.h.RejectACMEOrder(ctx, f.c, o); err != nil {
		t.Fatal(err)
	}
	if got = f.reload(o); got.Authorizations[0].Challenges[0].Status != db.ACMEInvalid || got.Authorizations[1].Status != db.ACMEDeactivated {
		t.Errorf("rejected order: %+v", got)
	}
	if ok, _ := f.h.StartACMEChallenge(ctx, o.Authorizations[1].Challenges[0].ID); ok {
		t.Error("challenge of a closed order started")
	}

	// By hand: accepted while a check runs, whose late outcome is dropped.
	o = f.order(a, "a.internal", "b.internal")
	f.h.StartACMEChallenge(ctx, o.Authorizations[0].Challenges[0].ID)
	if err := f.h.AcceptACMEOrder(ctx, f.c, o); err != nil {
		t.Fatal(err)
	}
	try(o, 0, 0, db.ACMEValid)
	if got := f.reload(o); got.Status != db.ACMEReady || got.Authorizations[0].Method != db.ACMEManual {
		t.Errorf("accepted order: %+v", got)
	}
	if err := f.h.AcceptACMEOrder(ctx, f.c, o); !errors.Is(err, ErrACMEState) {
		t.Errorf("accepted twice: %v", err)
	}
	if err := f.h.RejectACMEOrder(ctx, f.c, o); err != nil {
		t.Fatal(err)
	}
	if _, err := f.issue(o, time.Now().AddDate(0, 3, 0)); !errors.Is(err, ErrACMEState) {
		t.Errorf("rejected order issued: %v", err)
	}

	// The limit of open orders.
	f.order(a, "c.internal")
	if err := f.h.CreateACMEOrder(ctx, &db.ACMEOrder{ConnectorID: f.c.ID, AccountID: a.ID, Expires: time.Now()}, 1); !errors.Is(err, ErrACMEOrders) {
		t.Errorf("one order too many: %v", err)
	}
}

// TestACMECleanupBacklog: one run works through more certificates than one
// transaction takes, up to its limit, and the next goes on.
func TestACMECleanupBacklog(t *testing.T) {
	ctx := context.Background()
	f := newACME(t)
	key, err := pki.GenerateKey(pki.KeySpec{Type: "EC", Curve: "P-256"})
	if err != nil {
		t.Fatal(err)
	}
	defer func(b, n int) { cleanBatch, cleanBatches = b, n }(cleanBatch, cleanBatches)
	cleanBatch, cleanBatches = 10, 3
	most := cleanBatch * cleanBatches
	fillCerts(t, f.h, f.kr, f.root, key, most+cleanBatch+5)
	f.exec("UPDATE certs SET connector=?, not_after='2020-01-01T00:00:00Z' WHERE item<>?", f.c.ID, f.root)
	gen := mustSnap(t, f.h).Gen
	for _, want := range []int{most, cleanBatch + 5, 0} {
		if _, n, err := f.h.CleanACME(ctx, f.c, 0, 30); err != nil || n != want {
			t.Errorf("%d certificates, %v; want %d", n, err, want)
		}
	}
	snap := mustSnap(t, f.h)
	if len(snap.Certs) != 1 || snap.Certs[0].ID != f.root {
		t.Errorf("%d certificates left, want the CA's", len(snap.Certs))
	}
	if snap.Gen != gen+2 {
		t.Errorf("read the database %d times, want once for each run that did something", snap.Gen-gen)
	}
}

func TestACMECleanup(t *testing.T) {
	ctx := context.Background()
	f := newACME(t)
	a := f.account("one")
	finished := func(name string, notAfter time.Time) (*db.ACMEOrder, int64) {
		t.Helper()
		o := f.order(a, name)
		if err := f.h.AcceptACMEOrder(ctx, f.c, o); err != nil {
			t.Fatal(err)
		}
		id, err := f.issue(o, notAfter)
		if err != nil {
			t.Fatal(err)
		}
		f.exec("UPDATE acme_orders SET finished='2020-01-01T00:00:00Z' WHERE id=?", o.ID)
		return o, id
	}
	valid, _ := finished("valid.internal", time.Now().AddDate(0, 3, 0))
	recent, recentCert := finished("recent.internal", time.Now().AddDate(0, 0, -10))
	old, oldCert := finished("old.internal", time.Now().AddDate(0, 0, -40))
	open := f.order(a, "open.internal")
	late := f.order(a, "late.internal")
	f.exec("UPDATE acme_orders SET expires='2020-01-01T00:00:00Z' WHERE id=?", late.ID)

	if n, err := f.h.ExpireACMEOrders(ctx); err != nil || n != 1 {
		t.Fatalf("expired %d, %v", n, err)
	}
	if got := f.reload(late); got.Status != db.ACMEInvalid || got.Authorizations[0].Status != db.ACMEExpired {
		t.Errorf("expired order: %+v", got)
	}
	if o, c, err := f.h.CleanACME(ctx, f.c, 0, 0); err != nil || o != 0 || c != 0 {
		t.Errorf("cleanup off: %d %d %v", o, c, err)
	}
	if o, c, err := f.h.CleanACME(ctx, f.c, 90, 30); err != nil || o != 2 || c != 1 {
		t.Errorf("cleanup: %d orders, %d certificates, %v; want 2 and 1", o, c, err)
	}
	if f.reload(valid) == nil || f.reload(open) == nil || f.reload(recent) != nil || f.reload(old) != nil {
		t.Error("the wrong orders were deleted")
	}
	snap, _ := f.h.Snapshot(ctx)
	if findCert(snap, recentCert) == nil || findCert(snap, oldCert) != nil {
		t.Error("the wrong certificates are in the trash")
	}

	// Names proven in advance: expired ones go, but not while an order
	// shows them.
	advance := func(name string) *db.ACMEAuthorization {
		t.Helper()
		z := &db.ACMEAuthorization{AccountID: a.ID, Name: db.ACMEName{Type: "dns", Value: name}, Expires: time.Now().Add(time.Hour)}
		if err := f.h.CreateACMEAuthorization(ctx, z, 0); err != nil {
			t.Fatal(err)
		}
		return z
	}
	pending, unused, used := advance("pending.internal"), advance("unused.internal"), advance("used.internal")
	f.exec("UPDATE acme_authorizations SET status='valid', method='dns-01' WHERE id IN (?, ?)", unused.ID, used.ID)
	uses := &db.ACMEOrder{ConnectorID: f.c.ID, AccountID: a.ID, Names: []db.ACMEName{used.Name}, Expires: time.Now().Add(time.Minute),
		Authorizations: []*db.ACMEAuthorization{used}}
	if err := f.h.CreateACMEOrder(ctx, uses, 0); err != nil || uses.Status != db.ACMEReady {
		t.Fatalf("order with a proof: %s %v", uses.Status, err)
	}
	f.exec("UPDATE acme_authorizations SET expires='2020-01-01T00:00:00Z' WHERE account IS NOT NULL")
	if err := f.h.CreateACMEOrder(ctx, &db.ACMEOrder{ConnectorID: f.c.ID, AccountID: a.ID, Expires: time.Now(),
		Authorizations: []*db.ACMEAuthorization{used}}, 0); !errors.Is(err, ErrACMEState) {
		t.Errorf("order with an expired proof: %v", err)
	}
	if n, err := f.h.ExpireACMEOrders(ctx); err != nil || n != 1 {
		t.Errorf("expired %d in advance, %v", n, err)
	}
	if z, _ := f.h.DB.ACME().AuthorizationByID(ctx, pending.ID); z == nil || z.Status != db.ACMEExpired {
		t.Errorf("pending one: %+v", z)
	}
	if n, _, err := f.h.CleanACME(ctx, f.c, 90, 30); err != nil || n != 2 {
		t.Errorf("cleanup of what was proven in advance: %d %v", n, err)
	}
	if got := f.reload(uses); len(got.Authorizations) != 1 || got.Authorizations[0].ID != used.ID {
		t.Errorf("the order lost its proof: %+v", got)
	}

	// Deleting the account keeps the certificate, and revokes it on request.
	n, err := f.h.DeleteACMEAccount(ctx, f.c, a, true)
	if err != nil || n != 1 {
		t.Fatalf("delete account: %d revoked, %v", n, err)
	}
	snap, _ = f.h.Snapshot(ctx)
	if len(snap.Revocations) != 1 || len(IssuedBy(snap, f.c.ID)) != 2 {
		t.Errorf("%d revocations, %d certificates", len(snap.Revocations), len(IssuedBy(snap, f.c.ID)))
	}
	if n := f.count("SELECT COUNT(*) FROM acme_orders"); n != 0 {
		t.Errorf("%d orders left", n)
	}
}
