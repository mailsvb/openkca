package background

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/store"
	"github.com/mailsvb/openkca/internal/vault"
)

var testKDF = vault.Params{MemoryKiB: 64, Time: 1, Threads: 1}

func newStore(t *testing.T, names ...string) *store.Store {
	t.Helper()
	s, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var conf []store.Configured
	for _, n := range names {
		if err := s.Create(context.Background(), n, []byte("password-"+n), testKDF); err != nil {
			t.Fatal(err)
		}
		conf = append(conf, store.Configured{Label: strings.ToUpper(n), Path: filepath.Join(s.Dir, n+".okca"), Background: true})
	}
	if _, err := s.Configure(context.Background(), conf); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestOpenAndClose(t *testing.T) {
	ctx := context.Background()
	s := newStore(t, "one", "two", "three")
	h, err := Open(ctx, s, []string{"one", "two", "three"}, Secrets(map[string][]byte{
		"one": []byte("password-one"), "three": []byte("password-three")}))
	if err != nil {
		t.Fatal(err)
	}
	dbs := h.Databases()
	if len(dbs) != 2 || dbs[0].Name != "one" || dbs[0].Label != "ONE" || dbs[1].Name != "three" {
		t.Fatalf("databases = %+v", dbs)
	}
	if h.Get("two") != nil || h.Get("one") == nil {
		t.Fatal("Get")
	}
	d := h.Get("one")
	kr := d.Keyring()
	if kr == nil {
		t.Fatal("no keyring")
	}
	// The keyring opens keys: seal and open a blob with it.
	blob, err := kr.Seal([]byte("pkcs8"), []byte("spki"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := kr.Open(blob, []byte("spki")); err != nil || string(got) != "pkcs8" {
		t.Fatalf("open = %q, %v", got, err)
	}
	// A web session shares the open handle and unlocks with the password.
	hd, err := s.Acquire(ctx, "one")
	if err != nil {
		t.Fatal(err)
	}
	if hd != d.Handle {
		t.Fatal("web session got another handle")
	}
	if _, err := hd.Unlock(ctx, []byte("wrong")); err == nil {
		t.Fatal("wrong password accepted")
	}
	hd.Release()
	log, err := d.Handle.AuditLog(ctx, 0, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range log {
		if e.Action == "database.unlock" && strings.HasPrefix(e.Detail, "background") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no background unlock in the audit log: %+v", log)
	}
	// The configured password slot is protected while it runs.
	if d.Handle.ConfiguredMethod() == "" {
		t.Fatal("configured unlock method not recorded")
	}
	h.Close()
	if d.Keyring() != nil || h.Get("one") != nil {
		t.Fatal("not closed")
	}
	// all references are gone: the file lock is free again
	hd, err = s.Acquire(ctx, "one")
	if err != nil {
		t.Fatal(err)
	}
	hd.Release()
	if _, err := os.Stat(filepath.Join(s.Dir, "one.okca.lock")); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

// TestOpenFails: a database that cannot be opened does not keep the others
// closed. It is tried again, with the secret the configuration has then,
// until it opens.
func TestOpenFails(t *testing.T) {
	oldMin, oldMax := RetryMin, RetryMax
	RetryMin, RetryMax = 10*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { RetryMin, RetryMax = oldMin, oldMax })
	ctx := context.Background()
	s := newStore(t, "wrong", "gone", "good", "dropped")
	gone := filepath.Join(s.Dir, "gone.okca")
	if err := os.Rename(gone, gone+".away"); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	secrets := map[string][]byte{"wrong": []byte("nope"), "gone": []byte("password-gone"),
		"good": []byte("password-good"), "dropped": []byte("nope")}
	h, err := Open(ctx, s, []string{"wrong", "gone", "good", "dropped"}, func(name string) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		return bytes.Clone(secrets[name]), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if h.Get("good") == nil || len(h.Databases()) != 1 {
		t.Fatalf("open: %+v", h.Databases())
	}
	fs := h.Failures()
	if len(fs) != 3 || fs[0].Label != "WRONG" || !errors.Is(fs[0].Err, errWrongSecret) || !errors.Is(fs[1].Err, os.ErrNotExist) {
		t.Fatalf("failures: %+v", fs)
	}
	runCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { h.Run(runCtx); close(done) }()
	t.Cleanup(func() { stop(); <-done; h.Close() })
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		for range 500 {
			if ok() {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("%s: %+v", what, h.Failures())
	}
	first := fs[0].Next
	waitFor("no second try", func() bool { f, _ := h.Failure("wrong"); return f.Next.After(first.Add(RetryMax)) })
	if h.Get("wrong") != nil {
		t.Fatal("opened with a wrong secret")
	}
	// The file is back, the secret corrected, the other one taken out.
	if err := os.Rename(gone+".away", gone); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	secrets["wrong"] = []byte("password-wrong")
	delete(secrets, "dropped")
	mu.Unlock()
	waitFor("not opened", func() bool { return len(h.Failures()) == 0 })
	for _, n := range []string{"wrong", "gone"} {
		if d := h.Get(n); d == nil || d.Keyring() == nil || d.Handle.ConfiguredMethod() == "" {
			t.Fatalf("%s is not open", n)
		}
	}
	if c, _ := s.ConfiguredDB("dropped"); h.Get("dropped") != nil || c.Background {
		t.Fatal("dropped is still kept open")
	}
	// The wrong secret is in the database's audit log once, not per try.
	log, err := h.Get("wrong").Handle.AuditLog(ctx, 0, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range log {
		if e.Action == "database.unlock_failed" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d failures in the audit log", n)
	}
}

func TestOpenCancelled(t *testing.T) {
	s := newStore(t, "one")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Open(ctx, s, []string{"one"}, Secrets(map[string][]byte{"one": []byte("password-one")})); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func TestNilHolder(t *testing.T) {
	var h *Holder
	if h.Get("x") != nil || h.Databases() != nil {
		t.Fatal("nil holder")
	}
	h.Close()
}

// TestRunSignsCRLs: the background loop signs every CA's first CRL and a
// new one right after a revocation made in a web session.
func TestRunSignsCRLs(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := newStore(t, "one")
	h, err := Open(ctx, s, []string{"one"}, Secrets(map[string][]byte{"one": []byte("password-one")}))
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	// A web session issues a CA and a leaf.
	web, err := s.Acquire(ctx, "one")
	if err != nil {
		t.Fatal(err)
	}
	defer web.Release()
	kr, err := web.Unlock(ctx, []byte("password-one"))
	if err != nil {
		t.Fatal(err)
	}
	issue := func(name string, signer int64, ca bool) int64 {
		ext := pki.ExtSpec{CA: 2, AuthKey: true}
		if ca {
			ext = pki.ExtSpec{CA: 1, SubKey: true, KeyUse: 1<<5 | 1<<6}
		}
		id, err := web.Issue(ctx, store.IssueParams{Name: name, Subject: []pki.DNAttr{{Name: "CN", Value: name}},
			NewKey: &pki.KeySpec{Type: "EC", Curve: "P-256"}, SignerID: signer, NotBefore: time.Now().Add(-time.Hour),
			NotAfter: time.Now().AddDate(1, 0, 0), Hash: "sha256", Ext: ext}, kr)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	rootID := issue("Root", 0, true)
	done := make(chan struct{})
	go func() { h.Run(ctx); close(done) }()
	crlEntries := func() int {
		snap, _ := web.Snapshot(ctx)
		for _, c := range snap.Certs {
			if c.ID == rootID {
				dir, _ := web.CADir(c.Authority.UUID)
				der, err := os.ReadFile(filepath.Join(dir, "crl.der"))
				if err != nil {
					return -1
				}
				l, err := x509.ParseRevocationList(der)
				if err != nil {
					return -1
				}
				return len(l.RevokedCertificateEntries)
			}
		}
		return -1
	}
	waitFor := func(want int) {
		t.Helper()
		for range 100 {
			if crlEntries() == want {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("CRL entries %d, want %d", crlEntries(), want)
	}
	waitFor(0)
	leafID := issue("leaf", rootID, false)
	if err := web.Revoke(ctx, leafID, store.Revocation{Reason: 1}); err != nil {
		t.Fatal(err)
	}
	waitFor(1)
	cancel()
	<-done
}

// TestSignOnChange: new certificates alone do not have every CRL looked at
// again; other changes and the tick do.
func TestSignOnChange(t *testing.T) {
	ctx := context.Background()
	s := newStore(t, "one")
	web, err := s.Acquire(ctx, "one")
	if err != nil {
		t.Fatal(err)
	}
	defer web.Release()
	kr, err := web.Unlock(ctx, []byte("password-one"))
	if err != nil {
		t.Fatal(err)
	}
	rootID, err := web.Issue(ctx, store.IssueParams{Name: "Root", Subject: []pki.DNAttr{{Name: "CN", Value: "Root"}},
		NewKey: &pki.KeySpec{Type: "EC", Curve: "P-256"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0),
		Hash: "sha256", Ext: pki.ExtSpec{CA: 1, SubKey: true, KeyUse: 1<<5 | 1<<6}}, kr)
	if err != nil {
		t.Fatal(err)
	}
	key, err := pki.GenerateKey(pki.KeySpec{Type: "EC", Curve: "P-256"})
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.CreateRequest(pki.EmptyName, nil, key, "sha256")
	if err != nil {
		t.Fatal(err)
	}
	issue := func() int64 {
		t.Helper()
		id, _, err := web.IssueCSR(ctx, store.CSRIssue{Name: "device", CSR: csr, Subject: []pki.DNAttr{{Name: "CN", Value: "device"}},
			Ext: pki.ExtSpec{CA: 2, AuthKey: true}, SignerID: rootID, NotBefore: time.Now(), NotAfter: time.Now().AddDate(0, 1, 0)}, kr)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	d := &Database{Name: "one", Handle: web}
	// ran reports whether sign did its work: it then notes the snapshot.
	ran := func(tick bool) bool {
		t.Helper()
		if tick {
			d.signed = 0
		}
		was := d.signed
		d.sign(ctx, kr, tick)
		return d.signed != was
	}
	ran(true)
	for ran(false) { // what it signed itself is a change as well
	}
	id := issue()
	if ran(false) {
		t.Error("a new certificate has the CRLs looked at")
	}
	if !ran(true) {
		t.Error("the tick does not")
	}
	if err := web.Revoke(ctx, id, store.Revocation{Reason: 1}); err != nil {
		t.Fatal(err)
	}
	if !ran(false) {
		t.Error("a revocation does not")
	}
	snap, err := web.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range snap.Certs {
		if c.ID != rootID {
			continue
		}
		dir, err := web.CADir(c.Authority.UUID)
		if err != nil {
			t.Fatal(err)
		}
		der, err := os.ReadFile(filepath.Join(dir, "crl.der"))
		if err != nil {
			t.Fatal(err)
		}
		if l, err := x509.ParseRevocationList(der); err != nil || len(l.RevokedCertificateEntries) != 1 {
			t.Error("the revocation is not in the CRL", err)
		}
	}
}

// TestRunOCSP: the background loop issues the responder's certificate on
// its own, and the index follows a revocation made in a web session.
func TestRunOCSP(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := newStore(t, "one")
	s.OCSP = true
	h, err := Open(ctx, s, []string{"one"}, Secrets(map[string][]byte{"one": []byte("password-one")}))
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if h.Get("one").OCSP() != nil {
		t.Fatal("an index before the background work runs")
	}
	web, err := s.Acquire(ctx, "one")
	if err != nil {
		t.Fatal(err)
	}
	defer web.Release()
	kr, err := web.Unlock(ctx, []byte("password-one"))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { h.Run(ctx); close(done) }()
	issue := func(name string, signer int64, ext pki.ExtSpec) int64 {
		id, err := web.Issue(ctx, store.IssueParams{Name: name, Subject: []pki.DNAttr{{Name: "CN", Value: name}},
			NewKey: &pki.KeySpec{Type: "EC", Curve: "P-256"}, SignerID: signer, NotBefore: time.Now().Add(-time.Hour),
			NotAfter: time.Now().AddDate(1, 0, 0), Hash: "sha256", Ext: ext}, kr)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	root := issue("Root", 0, pki.ExtSpec{CA: 1, SubKey: true, KeyUse: 1<<5 | 1<<6})
	leaf := issue("leaf", root, pki.ExtSpec{CA: 2, AuthKey: true})
	snap, err := web.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	serial := ""
	for _, c := range snap.Certs {
		if c.ID == leaf {
			serial = c.Serial
		}
	}
	waitFor := func(what string, ok func(issued, revoked bool) bool) {
		t.Helper()
		for range 250 {
			for _, i := range h.Get("one").OCSP().Issuers() {
				if issued, rev := i.Status(serial); ok(issued, rev != nil) {
					return
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("OCSP never said", what)
	}
	waitFor("good", func(issued, revoked bool) bool { return issued && !revoked })
	if err := web.Revoke(ctx, leaf, store.Revocation{Reason: 1}); err != nil {
		t.Fatal(err)
	}
	waitFor("revoked", func(_, revoked bool) bool { return revoked })
	d := h.Get("one")
	cancel()
	<-done
	h.Close()
	if d.OCSP() != nil {
		t.Error("the index outlives the open database")
	}
}
