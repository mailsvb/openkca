package store

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/codec"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/keyprovider"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/vault"
)

// externalKeys is a key provider as an HSM would be one: the keys are with
// it, the database has only a reference, signers are of a type of their own
// and no key can be taken out. It stands in for the database's provider, so
// its keys are stored as if sealed with the data key.
type externalKeys struct {
	mu   sync.Mutex
	keys map[string]crypto.Signer // by reference
	down bool
}

var (
	_ keyprovider.Generator = (*externalKeys)(nil)
	_ keyprovider.Importer  = (*externalKeys)(nil)
)

var errProviderDown = errors.New("the key provider does not answer")

func (x *externalKeys) Signer(_ context.Context, k keyprovider.Key, _ keyprovider.Credentials) (crypto.Signer, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.down {
		return nil, errProviderDown
	}
	key := x.keys[string(k.Material)]
	if key == nil {
		return nil, fmt.Errorf("no key %q", k.Material)
	}
	return externalSigner{key}, nil
}

func (x *externalKeys) Generate(_ context.Context, spec pki.KeySpec, _ keyprovider.Credentials) (*keyprovider.Created, error) {
	key, err := pki.GenerateKey(spec)
	if err != nil {
		return nil, err
	}
	return x.add(key)
}

func (x *externalKeys) Import(_ context.Context, pkcs8, _ []byte, _ keyprovider.Credentials) (*keyprovider.Created, error) {
	key, err := pki.ParsePKCS8(pkcs8)
	if err != nil {
		return nil, err
	}
	return x.add(key)
}

func (x *externalKeys) add(key crypto.Signer) (*keyprovider.Created, error) {
	spki, err := pki.MarshalPublicKey(key.Public())
	if err != nil {
		return nil, err
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.down {
		return nil, errProviderDown
	}
	ref := fmt.Sprintf("slot-%d", len(x.keys)+1)
	x.keys[ref] = key
	return &keyprovider.Created{SPKI: spki, Protection: db.ProtDEK, Material: []byte(ref), Signer: externalSigner{key}}, nil
}

func (x *externalKeys) setDown(down bool) {
	x.mu.Lock()
	x.down = down
	x.mu.Unlock()
}

type externalSigner struct{ key crypto.Signer }

func (s externalSigner) Public() crypto.PublicKey { return s.key.Public() }

func (s externalSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.key.Sign(r, digest, opts)
}

// useExternalKeys makes every database of the store keep its keys outside.
func useExternalKeys(s *Store) *externalKeys {
	x := &externalKeys{keys: map[string]crypto.Signer{}}
	s.databaseKeys = func(*Handle) keyprovider.Provider { return x }
	return x
}

// TestExternalKeys runs a hierarchy whose keys are not in the database:
// everything that signs works, what needs the key itself is refused.
func TestExternalKeys(t *testing.T) {
	ctx := context.Background()
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.OCSP, s.BaseURLs = true, []string{"http://ca.example"}
	x := useExternalKeys(s)
	if err := s.Create(ctx, "ext", testPassword, testKDF); err != nil {
		t.Fatal(err)
	}
	h, _ := load(t, s, "ext")
	kr := krOf(t, h)
	issue := func(p IssueParams) int64 {
		t.Helper()
		id, err := h.Issue(ctx, p, kr)
		if err != nil {
			t.Fatalf("%s: %v", p.Name, err)
		}
		return id
	}
	rootP := params("Root", 0)
	rootP.NewKey, rootP.Hash = &pki.KeySpec{Type: "EC", Curve: "P-384"}, pki.HashAuto
	rootID := issue(rootP)
	subID := issue(params("Sub", rootID))
	leafID := issueLeaf(t, h, subID)

	now := time.Now()
	if signed, err := h.SignDueCRLs(ctx, kr, now); err != nil || len(signed) != 2 {
		t.Fatalf("CRLs signed for %v: %v", signed, err)
	}
	if issued, err := h.RenewOCSPResponders(ctx, kr, now); err != nil || len(issued) != 2 {
		t.Fatalf("OCSP responders for %v: %v", issued, err)
	}
	if ix, err := h.OCSPIndex(ctx, kr, nil, now); err != nil || len(ix.Issuers()) != 2 {
		t.Fatalf("OCSP index: %v", err)
	}
	if _, err := h.Renew(ctx, leafID, RenewOptions{NotBefore: now, NotAfter: now.AddDate(0, 1, 0)}, kr, nil); err != nil {
		t.Fatalf("renew: %v", err)
	}
	if _, err := h.CertToRequest(ctx, leafID, kr, nil); err != nil {
		t.Fatalf("to request: %v", err)
	}
	reqP := params("request", 0)
	reqP.Request = true
	reqID := issue(reqP)
	csr := findRequest(mustSnap(t, h), reqID)
	if _, _, err := h.IssueCSR(ctx, CSRIssue{Name: "device", CSR: csr.DER, Subject: []pki.DNAttr{{Name: "CN", Value: "device"}},
		Ext: pki.ExtSpec{CA: 2}, SignerID: subID, NotBefore: now, NotAfter: now.AddDate(0, 1, 0)}, kr); err != nil {
		t.Fatalf("issue from a CSR: %v", err)
	}
	if cas := ConnectorCAs(mustSnap(t, h), now); len(cas) != 2 {
		t.Errorf("connectors can use %d CAs, want 2", len(cas))
	}

	// An imported key goes to the provider as well.
	own, err := pki.GenerateKey(pki.KeySpec{Type: "RSA", Bits: 2048})
	if err != nil {
		t.Fatal(err)
	}
	pem, err := codec.PrivatePEM(own, nil)
	if err != nil {
		t.Fatal(err)
	}
	plans, err := h.PlanImport(ctx, codec.Probe("own.pem", pem, codec.ProbeOptions{}).Objects)
	if err != nil || len(plans) != 1 {
		t.Fatalf("import plan %v: %v", plans, err)
	}
	res, err := h.Import(ctx, plans, []int{0}, kr, nil)
	if err != nil {
		t.Fatal(err)
	}
	keyID := res[0].ID
	key := findKey(mustSnap(t, h), keyID)
	if alg, ok, err := h.CheckKey(ctx, key, kr, nil); err != nil || !ok || alg != "RSA" {
		t.Errorf("check of the imported key: %s %t %v", alg, ok, err)
	}
	p := params("With the imported key", 0)
	p.NewKey, p.KeyID, p.Ext = nil, keyID, pki.ExtSpec{CA: 2}
	issue(p)

	// The database has nothing but references.
	rows, err := h.DB.PrivateKeyRows(ctx)
	if err != nil || len(rows) != len(x.keys) {
		t.Fatalf("%d keys in the database, %d with the provider: %v", len(rows), len(x.keys), err)
	}
	for _, r := range rows {
		if x.keys[string(r.Blob)] == nil {
			t.Errorf("key %d is stored as %q", r.ID, r.Blob)
		}
	}

	// The keys themselves stay where they are.
	for _, f := range ExportFormats(mustSnap(t, h), []int64{keyID}) {
		if f.Flags&codec.FPrivate == 0 {
			continue
		}
		if _, err := h.Export(ctx, ExportRequest{Format: f.ID, IDs: []int64{keyID}, Password: []byte("export"), Keyring: kr}); !errors.Is(err, errNotExportable) {
			t.Errorf("export as format %d: %v", f.ID, err)
		}
	}
	if err := h.SetKeyPassword(ctx, keyID, kr, nil, []byte("password")); !errors.Is(err, errNotExportable) {
		t.Errorf("own password: %v", err)
	}
	if err := h.CreatePGP(ctx, keyID, nil, codec.PGPParams{Version: 4}, kr, nil); !errors.Is(err, errNotExportable) {
		t.Errorf("OpenPGP: %v", err)
	}

	// While the provider is away, nothing half done is stored, and the CRLs
	// are signed once it is back.
	x.setDown(true)
	before := mustSnap(t, h)
	if _, err := h.Issue(ctx, params("new key", subID), kr); !errors.Is(err, errProviderDown) {
		t.Errorf("issue with a new key: %v", err)
	}
	p = params("stored key", subID)
	p.NewKey, p.KeyID = nil, keyID
	if _, err := h.Issue(ctx, p, kr); !errors.Is(err, errProviderDown) {
		t.Errorf("issue: %v", err)
	}
	if after := mustSnap(t, h); len(after.Certs) != len(before.Certs) || len(after.Keys) != len(before.Keys) {
		t.Errorf("a failure stored %d certificates and %d keys", len(after.Certs)-len(before.Certs), len(after.Keys)-len(before.Keys))
	}
	if err := h.Revoke(ctx, leafID, Revocation{Reason: 1}); err != nil {
		t.Fatal(err)
	}
	if signed, err := h.SignDueCRLs(ctx, kr, now); err != nil || len(signed) != 0 {
		t.Errorf("CRLs signed without the provider: %v %v", signed, err)
	}
	x.setDown(false)
	if signed, err := h.SignDueCRLs(ctx, kr, now); err != nil || len(signed) != 1 || signed[0] != subID {
		t.Errorf("CRLs signed once the provider is back: %v %v", signed, err)
	}
}

// TestKeyStates checks what the kinds of stored keys can be used for.
func TestKeyStates(t *testing.T) {
	ctx := context.Background()
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Create(ctx, "states", testPassword, testKDF); err != nil {
		t.Fatal(err)
	}
	h, _ := load(t, s, "states")
	kr := krOf(t, h)
	add := func(name string) int64 {
		t.Helper()
		id, err := h.GenerateKey(ctx, name, "", pki.KeySpec{Type: "Ed25519"}, kr)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	// store inserts a key without a private part in the database.
	store := func(name string, protection int) int64 {
		t.Helper()
		key, _ := pki.GenerateKey(pki.KeySpec{Type: "Ed25519"})
		spki, _ := pki.MarshalPublicKey(key.Public())
		var id int64
		if err := h.DB.Write(ctx, func(tx *db.Tx) (err error) {
			id, err = tx.InsertKey(ctx, db.NewKey{Name: name, KeyType: "Ed25519", Len: 256, SPKI: spki, Protection: protection})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		h.changed(ctx)
		return id
	}
	own := add("own password")
	if err := h.SetKeyPassword(ctx, own, kr, nil, []byte("key password")); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		id                             int64
		usable, exportable, unattended bool
		err                            string // of unlock without a password
	}{
		{add("data key"), true, true, true, ""},
		{own, true, true, false, ErrNeedKeyPassword.Error()},
		{store("public", db.ProtNone), false, false, false, ErrNoPrivateKey.Error()},
		{store("token", db.ProtToken), false, false, false, errTokenKey.Error()},
	} {
		k := findKey(mustSnap(t, h), c.id)
		if k.Usable() != c.usable || k.Exportable() != c.exportable || k.Unattended() != c.unattended {
			t.Errorf("%s: usable %t, exportable %t, unattended %t", k.Name, k.Usable(), k.Exportable(), k.Unattended())
		}
		_, err := h.unlock(ctx, k.ID, k.KeyType, kr, nil)
		if (err == nil) != (c.err == "") || err != nil && !strings.HasPrefix(err.Error(), c.err) {
			t.Errorf("%s: unlock: %v", k.Name, err)
		}
	}
	var none *db.Key
	if none.Usable() || none.Exportable() || none.Unattended() {
		t.Error("a missing key can be used")
	}
	if _, err := h.GenerateKey(ctx, "locked", "", pki.KeySpec{Type: "Ed25519"}, nil); !errors.Is(err, vault.ErrLocked) {
		t.Errorf("a key without the data key: %v", err)
	}
}
