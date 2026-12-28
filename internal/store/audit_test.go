package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/audit"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
)

// auditDB creates the database "log" and opens it.
func auditDB(t *testing.T) (*Store, *Handle) {
	t.Helper()
	ctx := context.Background()
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Create(ctx, "log", testPassword, testKDF); err != nil {
		t.Fatal(err)
	}
	h, err := s.Acquire(ctx, "log")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Release)
	return s, h
}

func newest(t *testing.T, h *Handle, action string) *db.AuditEntry {
	t.Helper()
	log, err := h.AuditLog(context.Background(), 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	for i := range log {
		if log[i].Action == action {
			return &log[i]
		}
	}
	return nil
}

var ecKey = pki.KeySpec{Type: "EC", Curve: "P-256"}

// TestAuditRequired: what cannot be recorded does not happen.
func TestAuditRequired(t *testing.T) {
	ctx := context.Background()
	_, h := auditDB(t)
	kr := krOf(t, h)
	id, err := h.GenerateKey(ctx, "before", "", ecKey, kr)
	if err != nil {
		t.Fatal(err)
	}
	rootID, err := h.Issue(ctx, IssueParams{Name: "root", Subject: []pki.DNAttr{{Name: "CN", Value: "root"}}, KeyID: id,
		NotBefore: time.Now(), NotAfter: time.Now().AddDate(1, 0, 0), Hash: "auto",
		Ext: pki.ExtSpec{CA: 1, KeyUse: 1<<5 | 1<<6}}, kr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.DB.SQL.Exec(`CREATE TRIGGER full BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT, 'disk full'); END`); err != nil {
		t.Fatal(err)
	}
	for name, do := range map[string]func() error{
		"generate": func() error { _, err := h.GenerateKey(ctx, "after", "", ecKey, kr); return err },
		"rename":   func() error { return h.Rename(ctx, id, "after", "") },
		"password": func() error { return h.SetKeyPassword(ctx, id, kr, nil, []byte("own password")) },
		"options":  func() error { return h.SetSettings(ctx, map[string]string{"default_hash": "sha512"}) },
		"crl":      func() error { _, err := h.SignCRLNow(ctx, rootID, kr, nil); return err },
		"trash":    func() error { return h.Delete(ctx, id) },
		"dump": func() error {
			var b strings.Builder
			err := h.Dump(ctx, &b, kr, []byte("password"))
			if b.Len() > 0 {
				t.Error("dump written without a record")
			}
			return err
		},
		"export": func() error {
			res, err := h.Export(ctx, ExportRequest{Format: 1, IDs: []int64{id}})
			for f := range 200 { // the first format with the private key
				if r, e := h.Export(ctx, ExportRequest{Format: f, IDs: []int64{id}, Password: []byte("pw")}); e == nil && strings.Contains(string(r.Data), "PRIVATE") {
					t.Errorf("format %d hands out the key without a record", f)
				}
			}
			_ = res
			if err == nil {
				err = errors.New("only public formats")
			}
			return err
		},
	} {
		if err := do(); err == nil {
			t.Errorf("%s goes through without its audit entry", name)
		}
	}
	snap, err := h.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Keys) != 1 || snap.Keys[0].Name != "before" || snap.Keys[0].Protection != db.ProtDEK || len(snap.CRLs) != 0 ||
		snap.Settings["default_hash"] == "sha512" {
		t.Errorf("something changed: %+v", snap.Keys)
	}
}

// TestAuditSeal follows the log over closing the database, a new data key
// and tampering.
func TestAuditSeal(t *testing.T) {
	ctx := audit.WithActor(audit.WithClient(context.Background(), "192.0.2.1"), "password")
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Create(ctx, "log", testPassword, testKDF); err != nil {
		t.Fatal(err)
	}
	var sent []string
	s.OnAudit = func(log string, e audit.Event) { sent = append(sent, log+" "+e.Action) }
	open := func() *Handle {
		t.Helper()
		h, err := s.Acquire(ctx, "log")
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	check := func(h *Handle, problem string) audit.Report {
		t.Helper()
		rep, err := h.VerifyAudit(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if rep.Problem != problem {
			t.Fatalf("problem %q, want %q (%+v)", rep.Problem, problem, rep)
		}
		return rep
	}

	h := open()
	h.AuditFailure(ctx, "database.unlock_failed", 0, "password")
	kr, err := h.Unlock(ctx, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.GenerateKey(ctx, "k", "", ecKey, kr); err != nil {
		t.Fatal(err)
	}
	if e := newest(t, h, "key.generate"); e == nil || e.Actor != "password" || e.Client != "192.0.2.1" || e.MAC == nil {
		t.Errorf("entry %+v", e)
	}
	if rep := check(h, ""); rep.SealedFrom != 3 {
		t.Errorf("report %+v", rep)
	}
	if e := newest(t, h, "audit.verify"); e == nil || e.Failed() {
		t.Errorf("the check is not recorded: %+v", e)
	}
	h.Release()

	// Locked again: a failed login has no seal, the next login covers it.
	h = open()
	h.AuditFailure(ctx, "database.unlock_failed", 0, "password")
	if e := newest(t, h, "database.unlock_failed"); e.MAC != nil {
		t.Error("sealed while locked")
	}
	if _, err := h.Unlock(ctx, testPassword); err != nil {
		t.Fatal(err)
	}
	check(h, "")
	before, err := h.DB.Setting(ctx, settingAuditKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.ReplaceDataKey(ctx, testPassword); err != nil {
		t.Fatal(err)
	}
	if after, _ := h.DB.Setting(ctx, settingAuditKey); after == before || after == "" {
		t.Error("the audit key was not replaced")
	}
	check(h, "")
	h.Release()
	h = open()
	if _, err := h.Unlock(ctx, testPassword); err != nil {
		t.Fatal(err)
	}
	check(h, "")
	if len(sent) == 0 || sent[0] != "log database.unlock_failed" {
		t.Errorf("sent %v", sent)
	}

	// Someone changes an entry in the file.
	for _, stmt := range []string{"DROP TRIGGER audit_no_update", "UPDATE audit SET detail='x' WHERE action='key.generate'"} {
		if _, err := h.DB.SQL.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	if rep := check(h, audit.ProblemHash); rep.ProblemID != 4 {
		t.Errorf("report %+v", rep)
	}
	if e := newest(t, h, "audit.verify"); !e.Failed() {
		t.Error("a failed check is recorded as a success")
	}
	h.Release()

	// Someone damages the key: the database still opens, and says so.
	h = open()
	defer h.Release()
	if err := h.DB.SetSetting(ctx, settingAuditKey, "AAAA"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Unlock(ctx, testPassword); err != nil {
		t.Fatal(err)
	}
	if h.AuditSealed() {
		t.Error("the damaged key counts as good")
	}
}

func TestAuditFailures(t *testing.T) {
	ctx := context.Background()
	_, h := auditDB(t)
	kr := krOf(t, h)
	id, err := h.GenerateKey(ctx, "k", "", ecKey, kr)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.SetKeyPassword(ctx, id, kr, nil, []byte("own password")); err != nil {
		t.Fatal(err)
	}
	k := findKey(mustSnap(t, h), id)
	// Asking for the password is no failure, a wrong one is.
	if _, _, err := h.CheckKey(ctx, k, kr, nil); !errors.Is(err, ErrNeedKeyPassword) {
		t.Fatal(err)
	}
	if e := newest(t, h, "key.unlock_failed"); e != nil {
		t.Errorf("%+v", e)
	}
	if _, _, err := h.CheckKey(ctx, k, kr, []byte("wrong")); !errors.Is(err, ErrNeedKeyPassword) {
		t.Fatal(err)
	}
	if e := newest(t, h, "key.unlock_failed"); e == nil || !e.Failed() || e.ItemID != id {
		t.Errorf("%+v", e)
	}
	if err := h.Revoke(ctx, 999, Revocation{}); err == nil {
		t.Fatal("revoked nothing")
	}
	if e := newest(t, h, "cert.revoke"); e == nil || !e.Failed() || !strings.Contains(e.Detail, "not found") {
		t.Errorf("%+v", e)
	}
	each, err := h.ExportAudit(ctx, audit.Filter{Outcome: audit.Failure}, audit.CSV)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	if err := each(func(db.AuditEntry) error { n++; return nil }); err != nil || n != 2 {
		t.Errorf("exported %d, %v", n, err)
	}
	if e := newest(t, h, "audit.export"); e == nil || e.Data["outcome"] != audit.Failure {
		t.Errorf("%+v", e)
	}
}

func mustSnap(t *testing.T, h *Handle) *db.Snapshot {
	t.Helper()
	snap, err := h.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return snap
}
