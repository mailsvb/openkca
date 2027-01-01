package db

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/asn1"
	"fmt"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/audit"
)

// TestMigrateKeys: binding keys and accounts keep each other, and the keys of
// certificates revoked as compromised are blocked, also of those in the
// trash. What cannot be read does not stop the upgrade.
func TestMigrateKeys(t *testing.T) {
	ctx := context.Background()
	sdb, err := sql.Open("sqlite", testDSN(t, "v12.okca"))
	if err != nil {
		t.Fatal(err)
	}
	sdb.SetMaxOpenConns(1)
	t.Cleanup(func() { sdb.Close() })
	uuid := func(n int) string { return fmt.Sprintf("00000000-0000-7000-8000-%012d", n) }
	exec := func(stmt string, args ...any) {
		t.Helper()
		if _, err := sdb.Exec(stmt, args...); err != nil {
			t.Fatalf("%v: %s", err, stmt)
		}
	}
	for _, stmt := range slices.Concat(ddl, audit.DDL, acmeDDL, acmeAuthzDDL, []string{ocspDDL, ocspIndexDDL}, indexDDL, acmeProfilesDDL,
		acmeRenewalDDL, acmeDNSDDL, []string{
			fmt.Sprintf("PRAGMA application_id = %d", ApplicationID),
			"INSERT INTO settings (key, value) VALUES ('schema', '12')",
			`INSERT INTO connectors (id, uuid, type, name, label, created, modified) VALUES (1, '` + uuid(1) + `', 'acme', 'n', 'l', 'x', 'x')`,
			`INSERT INTO acme_eab_keys (id, uuid, connector, name, secret, created, used) VALUES
				(1, '` + uuid(21) + `', 1, 'used', NULL, '2026-01-01T00:00:00Z', '2026-02-01T00:00:00Z'), (2, '` + uuid(22) + `', 1, 'new', x'01', '2026-01-01T00:00:00Z', NULL)`,
			`INSERT INTO acme_accounts (id, uuid, connector, status, jwk, thumbprint, created, eab_key, binding) VALUES
				(5, '` + uuid(5) + `', 1, 'valid', '{}', 't', 'x', 1, '{b}'), (6, '` + uuid(6) + `', 1, 'valid', '{}', 'u', 'x', NULL, '')`,
		}) {
		exec(stmt)
	}
	spkis := map[string][]byte{}
	cert := func(id int, name string, reason int, trashed bool) {
		t.Helper()
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tpl := &x509.Certificate{SerialNumber: big.NewInt(int64(id)), Subject: pkix.Name{CommonName: name}, NotAfter: time.Now().AddDate(1, 0, 0)}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, k.Public(), k)
		if err != nil {
			t.Fatal(err)
		}
		spkis[name], _ = x509.MarshalPKIXPublicKey(k.Public())
		if name == "garbage" {
			der = []byte{1}
		}
		var gone any
		if trashed {
			gone = "2026-03-01T00:00:00Z"
		}
		exec(`INSERT INTO items (id, uuid, type, name, created, trashed) VALUES (?, ?, 'cert', ?, 'x', ?)`, id, uuid(100+id), name, gone)
		exec(`INSERT INTO certs (item, der, fingerprint, subject, issuer_name, key_fingerprint, serial, not_before, not_after) VALUES (?, ?, ?, ?, x'0A', ?, ?, 'x', 'x')`,
			id, der, Fingerprint(der), map[bool]string{true: "\n", false: name}[name == "ca"], Fingerprint(spkis[name]), fmt.Sprint(id))
		if reason >= 0 {
			exec("INSERT INTO revocations (ca, serial, date, reason) VALUES (1, ?, 'x', ?)", fmt.Sprint(id), reason)
		}
	}
	cert(1, "ca", -1, false)
	exec("UPDATE certs SET subject=x'0A' WHERE item=1")
	cert(2, "stolen", 1, false)
	cert(3, "stolen, trashed", 2, true)
	cert(4, "superseded", 4, false)
	cert(5, "garbage", 1, false)
	if changed, err := Migrate(ctx, sdb, func() error { return nil }); err != nil || !changed {
		t.Fatalf("migrate: %v %v", changed, err)
	}

	d := &DB{SQL: sdb}
	for name, spki := range spkis {
		k, err := d.BlockedKey(ctx, spki)
		if err != nil {
			t.Fatal(err)
		}
		if want := name == "stolen" || name == "stolen, trashed"; (k != nil) != want || want && (k.Reason != BlockedRevoked || !bytes.Equal(k.SPKI, spki)) {
			t.Errorf("%s: %+v", name, k)
		}
	}
	a := d.ACME()
	keys, err := a.EABKeys(ctx, 1)
	if err != nil || len(keys) != 2 {
		t.Fatalf("keys: %v %v", keys, err)
	}
	if k := keys[1]; k.Name != "used" || k.Registered != 1 || k.Accounts != 1 || k.MaxAccounts != 1 || k.Used.IsZero() || !k.LastUsed.Equal(k.Used) || !k.Revoked.IsZero() {
		t.Errorf("used key: %+v", k)
	}
	if k := keys[0]; k.Registered != 0 || k.Accounts != 0 || k.MaxAccounts != 1 || k.Secret == nil || !k.Expires.IsZero() || len(k.Names)+len(k.Profiles) != 0 {
		t.Errorf("unused key: %+v", k)
	}
	if l, err := a.Accounts(ctx, 1); err != nil || len(l) != 2 || l[1].EABName != "used" || l[1].EABUUID != uuid(21) || l[0].EABKeyID != 0 {
		t.Errorf("accounts: %+v %v", l, err)
	}
}

// TestSameKey: an RSA key is the same one whether its SPKI says RSA or
// RSA-PSS.
func TestSameKey(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	plain, _ := x509.MarshalPKIXPublicKey(k.Public())
	pss, err := asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}{pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}},
		asn1.BitString{Bytes: x509.MarshalPKCS1PublicKey(&k.PublicKey), BitLength: 8 * len(x509.MarshalPKCS1PublicKey(&k.PublicKey))}})
	if err != nil {
		t.Fatal(err)
	}
	o, _ := rsa.GenerateKey(rand.Reader, 2048)
	other, _ := x509.MarshalPKIXPublicKey(o.Public())
	if bytes.Equal(plain, pss) || !SameKey(plain, pss) || SameKey(plain, other) || SameKey(nil, nil) {
		t.Error("keys are compared wrongly")
	}
}
