package web

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"maps"
	"math/big"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/session"
	"github.com/mailsvb/openkca/internal/store"
	"github.com/mailsvb/openkca/internal/vault"
)

// certPageDBs opens the databases for the tests of the certificate pages:
// two imported ones and one with a certificate in every state.
func certPageDBs(t *testing.T, srv *Server, now time.Time) []*session.Session {
	t.Helper()
	ctx := context.Background()
	for _, name := range []string{"sample.xdb", "variants.xdb"} {
		if _, _, err := srv.store.Import(ctx, name, []byte("secret"), vault.Default); err != nil {
			t.Fatal(err)
		}
	}
	if err := srv.store.Create(ctx, "states", []byte("password1"), vault.Default); err != nil {
		t.Fatal(err)
	}
	ds := openSession(t, srv, "states", nil)
	ids := fillCerts(t, ds, 3)
	if err := ds.Handle.Revoke(ctx, ids[1], store.Revocation{}); err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ed, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Their issuer is not in the database.
	issuer := &x509.Certificate{Subject: pkix.Name{CommonName: "Elsewhere"}}
	err = ds.Handle.DB.Write(ctx, func(tx *db.Tx) error {
		for i, c := range []struct {
			cn       string
			from, to time.Time
		}{
			{"expired", now.AddDate(0, -2, 0), now.AddDate(0, -1, 0)},
			{"expiring", now.AddDate(-1, 0, 0), now.AddDate(0, 0, 1)},
			{"not yet", now.AddDate(0, 1, 0), now.AddDate(0, 2, 0)},
			{"no expiry", now, pki.NoExpiry},
			{"Ünïcode / = \\", now, time.Date(2060, 1, 2, 3, 4, 5, 0, time.UTC)},
		} {
			der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(int64(i) + 0xABC0),
				Subject:   pkix.Name{Organization: []string{"States"}, CommonName: c.cn},
				NotBefore: c.from, NotAfter: c.to}, issuer, ed, ec)
			if err != nil {
				return err
			}
			if _, err := tx.InsertCert(ctx, db.NewCert{Name: "cert " + itoa(i), DER: der}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return []*session.Session{openSession(t, srv, "sample", nil), openSession(t, srv, "variants", nil), ds}
}

// described returns a copy of a certificate with the stored fields replaced
// by what a full parse of the certificate says.
func described(c *db.Cert) (*db.Cert, *pki.CertInfo) {
	info, p := pki.DescribeCert(c.DER), *c
	p.Subject, p.Serial, p.NotBefore, p.NotAfter = nil, info.Serial, info.NotBefore, info.NotAfter
	return &p, info
}

// TestCertRows checks that the certificate list, made from the stored
// fields, shows and finds what the certificates themselves say.
func TestCertRows(t *testing.T) {
	_, srv := newTestServer(t)
	now := time.Now()
	states := map[string]bool{}
	for _, ds := range certPageDBs(t, srv, now) {
		snap, err := ds.Handle.Snapshot(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		list := func(q string) map[int64]Row {
			t.Helper()
			p, ok := srv.listData(httptest.NewRecorder(), getAs(ds, "certs?q="+url.QueryEscape(q)), "certs", "", nil)
			if !ok {
				t.Fatalf("%s: no list for %q", ds.DBName, q)
			}
			rows := map[int64]Row{}
			for _, r := range p.Data["Rows"].([]Row) {
				rows[r.ID] = r
			}
			return rows
		}
		revs := newIndex(snap).revs
		all := list("")
		if len(all) != len(snap.Certs) || len(all) == 0 {
			t.Fatalf("%s: %d rows for %d certificates", ds.DBName, len(all), len(snap.Certs))
		}
		for _, c := range snap.Certs {
			parsed, info := described(c)
			st := statusOf(parsed, revs, snap, now)
			states[st.Status] = true
			want := map[string]string{"cn": info.CommonName, "serial": info.Serial, "status": st.Status,
				"notbefore": info.NotBefore.UTC().Format("2006-01-02"), "notafter": info.NotAfter.UTC().Format("2006-01-02")}
			if info.NoExpiry {
				want["notafter"] = "—"
			}
			row := all[c.ID]
			for k, v := range want {
				if row.Cells[k] != v {
					t.Errorf("%s: %s: %s is %q, want %q", ds.DBName, c.Name, k, row.Cells[k], v)
				}
			}
			if row.Unusable != st.Unusable || row.Classes["notafter"] != st.After || row.Classes["notbefore"] != st.Before {
				t.Errorf("%s: %s: unusable %v, classes %v, want %+v", ds.DBName, c.Name, row.Unusable, row.Classes, st)
			}
			// The issuer and the SHA-1 fingerprint are not searched.
			sha := info.Fingerprints.SHA256
			for _, q := range []string{info.SubjectText, info.Serial, sha, strings.ToLower(sha[12:32]), info.IssuerText, info.Fingerprints.SHA1} {
				var want []int64
				for _, o := range snap.Certs {
					oi := pki.DescribeCert(o.DER)
					if matches(strings.ToLower(q), o.Name, o.Comment, oi.SubjectText, oi.Serial, oi.Fingerprints.SHA256) {
						want = append(want, o.ID)
					}
				}
				if got := slices.Sorted(maps.Keys(list(q))); !slices.Equal(got, want) {
					t.Errorf("%s: search for %q finds %v, want %v", ds.DBName, q, got, want)
				}
			}
		}
	}
	for _, s := range []string{"valid", "expiring", "expired", "notyet", "revoked"} {
		if !states["status."+s] {
			t.Errorf("no certificate is %s", s)
		}
	}
}

// TestCertStatsMatch checks the statistics against a full parse of every
// certificate.
func TestCertStatsMatch(t *testing.T) {
	_, srv := newTestServer(t)
	now := time.Now()
	status, keys, total := map[string]int{}, map[string]int{}, 0
	for _, ds := range certPageDBs(t, srv, now) {
		snap, err := ds.Handle.Snapshot(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		revs := newIndex(snap).revs
		for _, c := range snap.Certs {
			parsed, info := described(c)
			total++
			status[certState(parsed, revs, snap.Settings, now)]++
			k := keyFamily(info.PublicKey)
			if _, ok := keySlot[k]; !ok {
				k = "stats.other"
			}
			keys[k]++
		}
	}
	st := srv.readStats(context.Background(), now).view(allDBs)
	gotStatus, gotKeys := map[string]int{}, map[string]int{}
	for _, s := range st.Status {
		gotStatus[s.Key] = s.N
	}
	for _, s := range st.KeyTypes {
		gotKeys[s.Label] = s.N
	}
	if st.Total != total || !maps.Equal(gotStatus, status) || !maps.Equal(gotKeys, keys) {
		t.Errorf("%d certificates, %v, %v, want %d, %v, %v", st.Total, gotStatus, gotKeys, total, status, keys)
	}
	if len(status) != len(statusOrder) || len(keys) < 3 {
		t.Errorf("too few kinds of certificates: %v, %v", status, keys)
	}
}

// TestIndexInfo checks that an index parses a certificate only when it is
// asked for, and only once.
func TestIndexInfo(t *testing.T) {
	_, srv := newTestServer(t)
	for _, ds := range certPageDBs(t, srv, time.Now()) {
		snap, err := ds.Handle.Snapshot(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		ix := newIndex(snap)
		if len(ix.infos) != 0 {
			t.Fatalf("%s: %d certificates parsed in advance", ds.DBName, len(ix.infos))
		}
		c := snap.Certs[0]
		if ix.info(c) != ix.info(c) || len(ix.infos) != 1 {
			t.Errorf("%s: parsed again", ds.DBName)
		}
		// Rows of related certificates name the same issuer as a full parse.
		for _, c := range snap.Certs {
			info := pki.DescribeCert(c.DER)
			issuer := info.IssuerText
			if ca := ix.certs[c.IssuerID]; ca != nil && pki.DescribeCert(ca.DER).CommonName != "" || c.IssuerID == c.ID {
				issuer = pki.DescribeCert(ca.DER).CommonName
			}
			if u := certRow(c, ix, snap, time.Now()); u.SubjectCN != info.CommonName || u.IssuerCN != issuer ||
				!u.NotAfter.Equal(info.NotAfter) || u.NoExpiry != info.NoExpiry {
				t.Errorf("%s: %s: %+v", ds.DBName, c.Name, u)
			}
		}
	}
}
