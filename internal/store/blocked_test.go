package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/vault"
)

type blockedFixture struct {
	t    *testing.T
	h    *Handle
	kr   *vault.Keyring
	root int64
}

func newBlocked(t *testing.T) *blockedFixture {
	s := copyFixtures(t)
	if err := s.Create(t.Context(), "keys", testPassword, testKDF); err != nil {
		t.Fatal(err)
	}
	h, _ := load(t, s, "keys")
	f := &blockedFixture{t: t, h: h, kr: krOf(t, h)}
	f.root = f.issue("Root", 0, 0)
	return f
}

// issue makes a certificate, with the key of item key when it is not 0.
func (f *blockedFixture) issue(name string, signer, key int64) int64 {
	f.t.Helper()
	id, err := f.try(name, signer, key)
	if err != nil {
		f.t.Fatal(err)
	}
	return id
}

func (f *blockedFixture) try(name string, signer, key int64) (int64, error) {
	p := params(name, signer)
	if key != 0 {
		p.KeyID, p.NewKey = key, nil
	}
	if signer != 0 {
		p.Ext = pki.ExtSpec{SubAltName: "DNS:" + name + ".internal"}
	}
	return f.h.Issue(context.Background(), p, f.kr)
}

func (f *blockedFixture) keyOf(cert int64) int64 { return findCert(mustSnap(f.t, f.h), cert).KeyID }

func (f *blockedFixture) revoked(cert int64) int {
	snap := mustSnap(f.t, f.h)
	if r := revocationOf(snap, findCert(snap, cert)); r != nil {
		return r.ReasonBit
	}
	return -1
}

// refused checks that err is a refusal because of the key, or of the CA's.
func (f *blockedFixture) refused(what string, err error, ca bool) {
	f.t.Helper()
	var b *BlockedKeyError
	if !errors.As(err, &b) || b.CA != ca {
		f.t.Errorf("%s: %v", what, err)
	}
}

// TestCompromised: after a revocation as compromised nobody gets a
// certificate for the key, until that is undone.
func TestCompromised(t *testing.T) {
	ctx := t.Context()
	f := newBlocked(t)
	web := f.issue("web", f.root, 0)
	key := f.keyOf(web)
	twin := f.issue("twin", f.root, key)
	old := f.issue("old", f.root, key)
	if err := f.h.Revoke(ctx, old, Revocation{Reason: 4, SameKey: true}); err != nil {
		t.Fatal(err)
	}
	if f.revoked(web) >= 0 || f.revoked(twin) >= 0 {
		t.Error("another reason revoked the other certificates too")
	}
	f.issue("still", f.root, key)

	_, csr := reqFor(t, f, key)
	if err := f.h.Revoke(ctx, web, Revocation{Reason: 1, SameKey: true}); err != nil {
		t.Fatal(err)
	}
	if f.revoked(twin) != 1 || f.revoked(old) != 4 {
		t.Errorf("the others: %d, %d", f.revoked(twin), f.revoked(old))
	}
	_, err := f.try("new", f.root, key)
	f.refused("issue", err, false)
	_, err = f.try("self", 0, key)
	f.refused("self-signed", err, false)
	_, err = f.h.Renew(ctx, twin, RenewOptions{NotBefore: time.Now(), NotAfter: time.Now().AddDate(0, 1, 0)}, f.kr, nil)
	f.refused("renew", err, false)
	_, _, err = f.h.IssueCSR(ctx, CSRIssue{Name: "csr", CSR: csr, Ext: pki.ExtSpec{SubAltName: "DNS:csr.internal"}, SignerID: f.root,
		NotBefore: time.Now(), NotAfter: time.Now().AddDate(0, 1, 0)}, f.kr)
	f.refused("CSR", err, false)
	f.issue("other key", f.root, 0)

	// Undone for one, the other still says that it is compromised.
	if err := f.h.Unrevoke(ctx, web); err != nil {
		t.Fatal(err)
	}
	_, err = f.try("new", f.root, key)
	f.refused("issue after one is undone", err, false)
}

// TestUndoCompromised: undoing the revocation lifts the block it made, but
// not one made by hand.
func TestUndoCompromised(t *testing.T) {
	ctx := t.Context()
	f := newBlocked(t)
	web := f.issue("web", f.root, 0)
	if err := f.h.Revoke(ctx, web, Revocation{Reason: 1}); err != nil {
		t.Fatal(err)
	}
	if err := f.h.Unrevoke(ctx, web); err != nil {
		t.Fatal(err)
	}
	f.issue("again", f.root, f.keyOf(web))
	if _, err := f.h.BlockKey(ctx, web, false); err != nil {
		t.Fatal(err)
	}
	if err := f.h.Revoke(ctx, web, Revocation{Reason: 1}); err != nil {
		t.Fatal(err)
	}
	if err := f.h.Unrevoke(ctx, web); err != nil {
		t.Fatal(err)
	}
	_, err := f.try("once more", f.root, f.keyOf(web))
	f.refused("blocked by hand", err, false)
}

// TestBlockKey: by hand, for a certificate, its key or a CA, and back.
func TestBlockKey(t *testing.T) {
	ctx := t.Context()
	f := newBlocked(t)
	web := f.issue("web", f.root, 0)
	twin := f.issue("twin", f.root, f.keyOf(web))
	if n, err := f.h.BlockKey(ctx, f.keyOf(web), false); err != nil || n != 0 || f.revoked(web) >= 0 {
		t.Fatalf("block: %d %v", n, err)
	}
	l, err := f.h.DB.BlockedKeys(ctx)
	if err != nil || len(l) != 1 || l[0].Reason != db.BlockedManual {
		t.Fatalf("list: %v %v", l, err)
	}
	if n, err := f.h.RevokeBlocked(ctx, l[0]); err != nil || n != 2 || f.revoked(web) != 1 || f.revoked(twin) != 1 {
		t.Errorf("revoke: %d %v", n, err)
	}
	if err := f.h.UnblockKey(ctx, l[0]); err != nil {
		t.Fatal(err)
	}
	f.issue("again", f.root, f.keyOf(web))

	// A CA signs no certificates, but its CRL.
	sub, err := f.h.Issue(ctx, params("Sub", f.root), f.kr)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := f.h.BlockKey(ctx, sub, true); err != nil || n != 1 || f.revoked(sub) != 2 {
		t.Fatalf("block a CA: %d %v, reason %d", n, err, f.revoked(sub))
	}
	_, err = f.try("below", sub, 0)
	f.refused("below the CA", err, true)
	if _, err := f.h.SignCRLNow(ctx, sub, f.kr, nil); err != nil {
		t.Errorf("CRL: %v", err)
	}
	if _, err := f.h.BlockKey(ctx, f.root, false); err != nil {
		t.Fatal(err)
	}
	if p := CAProblem(mustSnap(t, f.h), f.root, time.Now()); p != ConnCABlocked {
		t.Errorf("CA problem: %q", p)
	}
}

// reqFor makes a request with a key of the database.
func reqFor(t *testing.T, f *blockedFixture, key int64) (int64, []byte) {
	t.Helper()
	p := params("request", 0)
	p.Request, p.KeyID, p.NewKey, p.Ext = true, key, nil, pki.ExtSpec{}
	id, err := f.h.Issue(t.Context(), p, f.kr)
	if err != nil {
		t.Fatal(err)
	}
	return id, findRequest(mustSnap(t, f.h), id).DER
}

func TestBindingOptions(t *testing.T) {
	ctx := t.Context()
	f := newACME(t)
	register := func(k *db.ACMEEABKey, thumb string) error {
		_, _, err := f.h.CreateACMEAccount(ctx, f.c, &db.ACMEAccount{JWK: "{}", Thumbprint: thumb, EABKeyID: k.ID, Binding: "{}"})
		return err
	}
	get := func(k *db.ACMEEABKey) *db.ACMEEABKey {
		t.Helper()
		got, err := f.h.DB.ACME().EABKey(ctx, f.c.ID, k.UUID)
		if err != nil || got == nil {
			t.Fatal(err)
		}
		return got
	}
	make := func(o db.EABOptions) *db.ACMEEABKey {
		t.Helper()
		k, _, err := f.h.CreateEABKey(ctx, f.c, "key", o, f.kr)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	two := make(db.EABOptions{MaxAccounts: 2, Names: []string{"*.lab.internal"}, Profiles: []string{"short"}, Expires: time.Now().Add(time.Hour)})
	for i, want := range []error{nil, nil, ErrEABUsed} {
		if err := register(two, "two"+string(rune('a'+i))); !errors.Is(err, want) {
			t.Errorf("account %d: %v", i, err)
		}
	}
	if k := get(two); k.Registered != 2 || k.Accounts != 2 || k.Secret != nil || k.Names[0] != "*.lab.internal" || k.Profiles[0] != "short" {
		t.Errorf("two accounts: %+v", k)
	}
	// It is used up for good: the secret is gone.
	if err := f.h.ChangeEABKey(ctx, f.c, two, "renamed", db.EABOptions{MaxAccounts: 9}); err != nil {
		t.Fatal(err)
	}
	if k := get(two); k.Name != "renamed" || k.MaxAccounts != 2 || len(k.Names) != 0 || !k.Expires.IsZero() {
		t.Errorf("changed: %+v", k)
	}

	many := make(db.EABOptions{})
	for _, s := range []string{"m1", "m2", "m3"} {
		if err := register(many, s); err != nil {
			t.Error(err)
		}
	}
	if k := get(many); k.Secret == nil || k.Accounts != 3 {
		t.Errorf("any number: %+v", k)
	}
	// Fewer than it has: no more.
	if err := f.h.ChangeEABKey(ctx, f.c, many, "key", db.EABOptions{MaxAccounts: 2}); err != nil {
		t.Fatal(err)
	}
	if k := get(many); k.Secret != nil || !errors.Is(register(k, "m4"), ErrEABUsed) {
		t.Errorf("fewer accounts: %+v", k)
	}
	if err := register(make(db.EABOptions{Expires: time.Now().Add(-time.Hour)}), "late"); !errors.Is(err, ErrEABUsed) {
		t.Errorf("expired: %v", err)
	}
	if err := f.h.DeleteEABKey(ctx, f.c, many); !errors.Is(err, ErrACMEState) {
		t.Errorf("deleted with accounts: %v", err)
	}

	// Revoked with its accounts, for good.
	l, _ := f.h.DB.ACME().AccountsOfKey(ctx, many.ID)
	if err := f.h.DisableACMEAccount(ctx, f.c, l[0]); err != nil {
		t.Fatal(err)
	}
	if n, _, err := f.h.RevokeEABKey(ctx, f.c, many, true); err != nil || n != 2 {
		t.Fatalf("revoke: %d %v", n, err)
	}
	if _, _, err := f.h.RevokeEABKey(ctx, f.c, many, false); !errors.Is(err, ErrACMEState) {
		t.Errorf("revoked twice: %v", err)
	}
	l, _ = f.h.DB.ACME().AccountsOfKey(ctx, many.ID)
	for _, a := range l {
		if a.Status != db.ACMEDisabled || !a.EABRevoked {
			t.Errorf("account: %+v", a)
		}
		if err := f.h.EnableACMEAccount(ctx, f.c, a); !errors.Is(err, ErrACMEState) {
			t.Errorf("enabled again: %v", err)
		}
	}
	if err := f.h.ChangeEABKey(ctx, f.c, many, "x", db.EABOptions{}); !errors.Is(err, ErrACMEState) {
		t.Errorf("changed after that: %v", err)
	}
}
