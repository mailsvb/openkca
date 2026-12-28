package store

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/mailsvb/openkca/internal/audit"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/vault"
)

// settingAuditKey holds the random key that seals the audit log, itself
// sealed with the data key.
const settingAuditKey = "audit_key"

// auditKeyAAD binds the sealed audit key to its purpose.
var auditKeyAAD = []byte("openkca audit key")

const auditKeyLen = 32

func sealAuditKey(kr *vault.Keyring, key []byte) (string, error) {
	blob, err := kr.Seal(key, auditKeyAAD)
	return base64.StdEncoding.EncodeToString(blob), err
}

func openAuditKey(kr *vault.Keyring, setting string) ([]byte, error) {
	blob, err := base64.StdEncoding.DecodeString(setting)
	if err != nil {
		return nil, err
	}
	key, err := kr.Open(blob, auditKeyAAD)
	if err == nil && len(key) != auditKeyLen {
		err = errors.New("the audit key has the wrong length")
	}
	return key, err
}

func newAuditKey() []byte {
	key := make([]byte, auditKeyLen)
	rand.Read(key)
	return key
}

// OpenAudit makes the audit log seal its entries from now on, with the
// key that kr opens; the first time it creates that key. Every way to
// unlock the database calls it before anything else is recorded. The key
// stays in memory until the database is closed.
//
// A key that does not open was tampered with. That does not lock the user
// out: the entries go without a seal, which VerifyAudit reports.
func (h *Handle) OpenAudit(ctx context.Context, kr *vault.Keyring) error {
	h.auditMu.Lock()
	defer h.auditMu.Unlock()
	if h.auditOpen {
		return nil
	}
	setting, err := h.DB.Setting(ctx, settingAuditKey)
	if err != nil {
		return err
	}
	if setting != "" {
		key, err := openAuditKey(kr, setting)
		if err != nil {
			slog.Error("the audit log's key does not open: new entries are not sealed", "db", h.Name, "err", err)
			return nil
		}
		h.DB.SetAuditKey(key)
		h.auditOpen = true
		return nil
	}
	key := newAuditKey()
	if setting, err = sealAuditKey(kr, key); err != nil {
		return err
	}
	err = h.DB.Write(ctx, func(tx *db.Tx) error {
		if err := tx.SetSetting(ctx, settingAuditKey, setting); err != nil {
			return err
		}
		tx.SetAuditKey(key)
		return tx.Audit(ctx, "audit.key", 0, "entries are sealed from here on")
	})
	if err != nil {
		return err
	}
	h.auditOpen = true
	return nil
}

// AuditSealed reports whether the audit log seals its entries: false on an
// unlocked database means that the key was damaged.
func (h *Handle) AuditSealed() bool {
	h.auditMu.Lock()
	defer h.auditMu.Unlock()
	return h.auditOpen
}

// Audit records something that is not a change to the database, such as a
// login. An error means that it is not recorded: the caller must not go on
// with it.
func (h *Handle) Audit(ctx context.Context, action string, id int64, detail string) error {
	return h.Record(ctx, db.AuditEntry{Action: action, ItemID: id, Detail: detail})
}

// Record is Audit for a whole entry.
func (h *Handle) Record(ctx context.Context, e db.AuditEntry) error {
	err := h.DB.Record(context.WithoutCancel(ctx), e)
	if err != nil {
		slog.Error("writing the audit log failed", "db", h.Name, "action", e.Action, "err", err)
	}
	return err
}

// AuditFailure records that something failed or was refused. There is
// nothing left to stop when that cannot be recorded, so it is only logged.
func (h *Handle) AuditFailure(ctx context.Context, action string, id int64, detail string) {
	h.Record(ctx, db.AuditEntry{Action: action, Outcome: audit.Failure, ItemID: id, Detail: detail})
}

// failed records in the audit log that an action ended with *err, if it
// did; it is deferred. What asks the user for more input is not a failure:
// a missing password or subject entry. A wrong key password is recorded
// where it is tried (keyDER).
func (h *Handle) failed(ctx context.Context, err *error, action string, id int64) {
	var missing *MissingAttrError
	if *err == nil || errors.Is(*err, ErrNeedKeyPassword) || errors.Is(*err, ErrNeedExportPassword) ||
		errors.As(*err, &missing) || errors.Is(*err, context.Canceled) {
		return
	}
	h.AuditFailure(ctx, action, id, (*err).Error())
}

// AuditLog returns audit entries newest first (all for itemID 0).
func (h *Handle) AuditLog(ctx context.Context, itemID, before int64, limit int) ([]db.AuditEntry, error) {
	return h.DB.AuditLog(ctx, itemID, before, limit)
}

// FindAudit returns the audit entries f selects, newest first.
func (h *Handle) FindAudit(ctx context.Context, f audit.Filter) ([]db.AuditEntry, error) {
	return audit.List(ctx, h.DB.SQL, f)
}

// ProblemAuditKey is VerifyAudit's report that the key of the seals is
// damaged.
const ProblemAuditKey = "key"

// VerifyAudit checks the audit log and records that and its result.
func (h *Handle) VerifyAudit(ctx context.Context) (audit.Report, error) {
	rep, err := h.DB.VerifyAudit(ctx)
	if err != nil {
		return rep, err
	}
	if rep.OK() && !h.AuditSealed() {
		rep.Problem = ProblemAuditKey
	}
	return rep, h.Record(ctx, VerifyEvent(rep))
}

// VerifyEvent is the audit entry about a check of the log itself.
func VerifyEvent(rep audit.Report) db.AuditEntry {
	e := db.AuditEntry{Action: "audit.verify", Detail: fmt.Sprintf("%d entries intact", rep.Entries),
		Data: map[string]any{"entries": rep.Entries}}
	if !rep.OK() {
		e.Outcome = audit.Failure
		e.Detail = fmt.Sprintf("problem %q at entry %d", rep.Problem, rep.ProblemID)
		e.Data["problem"], e.Data["entry"] = rep.Problem, rep.ProblemID
	}
	return e
}

// ExportAudit records the export of the entries f selects and returns a
// function that passes them to fn, oldest first, that entry included.
func (h *Handle) ExportAudit(ctx context.Context, f audit.Filter, format string) (func(fn func(db.AuditEntry) error) error, error) {
	var last int64
	err := h.DB.Write(ctx, func(tx *db.Tx) error {
		e := ExportEvent(f, format)
		if err := tx.Record(ctx, e); err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, "SELECT MAX(id) FROM audit").Scan(&last)
	})
	if err != nil {
		return nil, err
	}
	return func(fn func(db.AuditEntry) error) error { return audit.Each(ctx, h.DB.SQL, f, last, fn) }, nil
}

// ExportEvent is the audit entry about an export of the log itself.
func ExportEvent(f audit.Filter, format string) db.AuditEntry {
	data := map[string]any{"format": format}
	set := func(k, v string) {
		if v != "" {
			data[k] = v
		}
	}
	if !f.From.IsZero() {
		set("from", f.From.UTC().Format(time.RFC3339))
	}
	if !f.To.IsZero() {
		set("to", f.To.UTC().Format(time.RFC3339))
	}
	set("category", f.Category)
	set("outcome", f.Outcome)
	set("text", f.Text)
	return db.AuditEntry{Action: "audit.export", Detail: format, Data: data}
}

func keySpecText(s pki.KeySpec) string {
	switch {
	case s.Bits != 0:
		return fmt.Sprintf("%s %d", s.Type, s.Bits)
	case s.Curve != "":
		return s.Type + " " + s.Curve
	case s.Param != "":
		return s.Type + " " + s.Param
	}
	return s.Type
}

func issueAction(p IssueParams) string {
	if p.Request {
		return "request.create"
	}
	return "cert.issue"
}

func issueDetail(p IssueParams) string {
	d := "self-signed"
	if p.SignerID != 0 {
		d = fmt.Sprintf("signed by %d", p.SignerID)
	}
	if p.Request {
		d = ""
	}
	if p.NewKey != nil {
		d += ", new key " + keySpecText(*p.NewKey)
	}
	if p.FromReqID != 0 {
		d += fmt.Sprintf(", from request %d", p.FromReqID)
	}
	return strings.TrimPrefix(d, ", ")
}

// certData is what the audit log keeps of an issued certificate for
// programs: enough to find it without the database.
func certData(der []byte, ca *db.Cert) map[string]any {
	c, err := pki.ParseCertificate(der)
	if err != nil {
		return nil
	}
	d := map[string]any{"serial": pki.SerialHex(c.SerialNumber), "subject": c.Subject.String(),
		"not_before": c.NotBefore.UTC().Format(time.RFC3339), "not_after": c.NotAfter.UTC().Format(time.RFC3339),
		"sha256": fmt.Sprintf("%x", db.Fingerprint(der))}
	if ca != nil {
		d["issuer_uuid"], d["issuer_name"] = ca.UUID, ca.Name
	}
	return d
}

func revocationData(serial string, reason int) map[string]any {
	return map[string]any{"serial": serial, "reason": reason, "reason_name": reasonName(reason)}
}

func reasonName(reason int) string {
	if reason >= 0 && reason < len(pki.ReasonNames) {
		return pki.ReasonNames[reason]
	}
	return ""
}

func settingsText(values map[string]string) string {
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for i, k := range keys {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s=%s", k, values[k])
	}
	return b.String()
}
