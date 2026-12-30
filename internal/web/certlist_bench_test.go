package web

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/session"
	"github.com/mailsvb/openkca/internal/vault"
)

// openSession opens a database of the server and starts a session with it,
// without going through the login.
func openSession(t testing.TB, srv *Server, name string, kr *vault.Keyring) *session.Session {
	t.Helper()
	h, err := srv.store.Acquire(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	return srv.dbs.Create("test", name, h, kr, nil)
}

// getAs returns a GET request made in the database session ds.
func getAs(ds *session.Session, path string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, dbPath(ds.DBName)+path, nil)
	return r.WithContext(context.WithValue(r.Context(), ctxDB, ds))
}

// testCert is a certificate that fillTree stored.
type testCert struct {
	id   int64
	cert *x509.Certificate
	key  crypto.Signer // a CA's
}

// fillTree stores certificates in one transaction. fill gets a function
// that signs one with the CA by, nil for a self-signed one, valid for days
// from now, and stores it; it may run twice, if the transaction does.
func fillTree(t testing.TB, ds *session.Session, fill func(add func(by *testCert, name string, ca bool, days int) *testCert)) {
	t.Helper()
	ctx := context.Background()
	leaf, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	from, serial := time.Now().AddDate(0, 0, -30), int64(0)
	err = ds.Handle.DB.Write(ctx, func(tx *db.Tx) error {
		fill(func(by *testCert, name string, ca bool, days int) *testCert {
			serial++
			c := &x509.Certificate{SerialNumber: big.NewInt(serial),
				Subject:   pkix.Name{Country: []string{"DE"}, Organization: []string{"Example"}, CommonName: name},
				NotBefore: from, NotAfter: time.Now().AddDate(0, 0, days), BasicConstraintsValid: true, IsCA: ca}
			out := &testCert{cert: c, key: leaf}
			if ca {
				c.KeyUsage = x509.KeyUsageCertSign
				if out.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
					t.Fatal(err)
				}
			} else {
				c.DNSNames, c.KeyUsage, c.ExtKeyUsage = []string{name}, x509.KeyUsageDigitalSignature, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
			}
			if by == nil {
				by = out
			}
			der, err := x509.CreateCertificate(rand.Reader, c, by.cert, out.key.Public(), by.key)
			if err != nil {
				t.Fatal(err)
			}
			if out.id, err = tx.InsertCert(ctx, db.NewCert{Name: name, Source: db.SourceGenerated, DER: der}); err != nil {
				t.Fatal(err)
			}
			return out
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// fillCerts stores a root CA and n certificates it signed and returns
// their IDs, the root's first.
func fillCerts(t testing.TB, ds *session.Session, n int) (ids []int64) {
	t.Helper()
	fillTree(t, ds, func(add func(*testCert, string, bool, int) *testCert) {
		root := add(nil, "Bench Root", true, 3650)
		ids = []int64{root.id}
		for i := range n {
			ids = append(ids, add(root, fmt.Sprintf("d%d.internal", i), false, 30).id)
		}
	})
	return ids
}

// BenchmarkCertPages measures the pages of a database with many
// certificates: the list's rows (all, and found by a search), the whole
// list page, the page of one certificate, and the statistics.
func BenchmarkCertPages(b *testing.B) {
	const stored = 4000
	ctx := context.Background()
	_, srv := newTestServer(b)
	if err := srv.store.Create(ctx, "bench", []byte("password1"), vault.Default); err != nil {
		b.Fatal(err)
	}
	ds := openSession(b, srv, "bench", nil)
	ids := fillCerts(b, ds, stored)
	if _, err := ds.Handle.Snapshot(ctx); err != nil {
		b.Fatal(err)
	}
	rows := func(path string, want int) func(*testing.B) {
		return func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				p, ok := srv.listData(httptest.NewRecorder(), getAs(ds, path), "certs", "", nil)
				if !ok || len(p.Data["Rows"].([]Row)) != want {
					b.Fatal("wrong rows")
				}
			}
		}
	}
	b.Run("rows", rows("certs", 2)) // the CA, and the row that loads what it issued
	b.Run("part", rows("certs?parent="+itoa(int(ids[0])), listPart+1))
	b.Run("search", rows("certs?q=d77.internal", 1))
	b.Run("page", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			r, w := getAs(ds, "certs"), httptest.NewRecorder()
			r.SetPathValue("tab", "certs")
			if srv.list(w, r); w.Code != http.StatusOK {
				b.Fatal(w.Code)
			}
		}
	})
	item := func(id int64) func(*testing.B) {
		return func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				r := getAs(ds, "item/"+itoa(int(id)))
				r.SetPathValue("id", itoa(int(id)))
				if _, _, ok := srv.itemDetail(httptest.NewRecorder(), r); !ok {
					b.Fatal("no item")
				}
			}
		}
	}
	b.Run("item", item(ids[1]))
	b.Run("ca", item(ids[0]))
	b.Run("stats", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if st := srv.readStats(ctx, time.Now()).view(allDBs); st.Total != stored+1 {
				b.Fatal(st.Total)
			}
		}
	})
}

// BenchmarkCertTree measures the parts of the nested list in a database
// with a hundred thousand certificates below a hundred CAs of one root.
func BenchmarkCertTree(b *testing.B) {
	ctx := context.Background()
	_, srv := newTestServer(b)
	if err := srv.store.Create(ctx, "bench", []byte("password1"), vault.Default); err != nil {
		b.Fatal(err)
	}
	ds := openSession(b, srv, "bench", nil)
	var root, sub *testCert
	fillTree(b, ds, func(add func(*testCert, string, bool, int) *testCert) {
		root = add(nil, "Bench Root", true, 3650)
		for i := range 100 {
			sub = add(root, fmt.Sprintf("Bench CA %d", i), true, 3000)
			for k := range 1000 {
				add(sub, fmt.Sprintf("d%d-%d.internal", i, k), false, 30)
			}
		}
	})
	if _, err := ds.Handle.Snapshot(ctx); err != nil {
		b.Fatal(err)
	}
	for _, c := range []struct{ name, path string }{
		{"top", "certs"}, {"cas", "certs?parent=" + itoa(int(root.id))}, {"part", "certs?parent=" + itoa(int(sub.id))},
	} {
		b.Run(c.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, ok := srv.listData(httptest.NewRecorder(), getAs(ds, c.path), "certs", "", nil); !ok {
					b.Fatal("no list")
				}
			}
		})
	}
	b.Run("index", func(b *testing.B) {
		snap, _ := ds.Handle.Snapshot(ctx)
		for b.Loop() {
			newIndex(snap)
		}
	})
}
