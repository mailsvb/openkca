package web

import (
	"context"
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

// fillCerts stores a root CA and n certificates it signed in one
// transaction and returns their IDs, the root's first.
func fillCerts(t testing.TB, ds *session.Session, n int) (ids []int64) {
	t.Helper()
	ctx := context.Background()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	from := time.Now().Add(-time.Hour)
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{Country: []string{"DE"}, CommonName: "Bench Root"},
		NotBefore: from, NotAfter: from.AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	err = ds.Handle.DB.Write(ctx, func(tx *db.Tx) error {
		ids = nil
		insert := func(c *x509.Certificate) error {
			der, err := x509.CreateCertificate(rand.Reader, c, root, key.Public(), key)
			if err != nil {
				return err
			}
			id, err := tx.InsertCert(ctx, db.NewCert{Name: c.Subject.CommonName, Source: db.SourceGenerated, DER: der})
			ids = append(ids, id)
			return err
		}
		if err := insert(root); err != nil {
			return err
		}
		for i := range n {
			name := fmt.Sprintf("d%d.internal", i)
			if err := insert(&x509.Certificate{SerialNumber: big.NewInt(int64(i) + 1000),
				Subject:  pkix.Name{Country: []string{"DE"}, Organization: []string{"Example"}, CommonName: name},
				DNSNames: []string{name}, NotBefore: from, NotAfter: from.AddDate(0, 1, 0),
				KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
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
