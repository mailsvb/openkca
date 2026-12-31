package web

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/mailsvb/openkca/internal/acme"
	"github.com/mailsvb/openkca/internal/audit"
	"github.com/mailsvb/openkca/internal/codec"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/i18n"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/store"
	"github.com/mailsvb/openkca/internal/vault"
)

var (
	tagRE      = regexp.MustCompile(`(?s)<[^>]*>`)
	entityRE   = regexp.MustCompile(`&[a-zA-Z]+;|&#[0-9]+;`)
	letterRE   = regexp.MustCompile(`\p{L}`)
	attrTextRE = regexp.MustCompile(`(?i)\b(title|placeholder|alt|aria-label)="([^"]*)"`)
	actionRE   = regexp.MustCompile(`(?s)\{\{.*?\}\}`)
	tKeyRE     = regexp.MustCompile(`\bT "([a-z0-9_.]+)"`)
)

// TestNoLiteralText fails on any user-visible text in a template that does
// not come from the message catalog: template actions are masked, then tags
// are removed and no letters may remain; text attributes are checked too.
func TestNoLiteralText(t *testing.T) {
	files, err := fs.Glob(templateFS, "templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		src, _ := fs.ReadFile(templateFS, f)
		masked := actionRE.ReplaceAllString(string(src), "\x00")
		for _, m := range attrTextRE.FindAllStringSubmatch(masked, -1) {
			if letterRE.MatchString(m[2]) {
				t.Errorf("%s: literal %s=%q", f, m[1], m[2])
			}
		}
		visible := entityRE.ReplaceAllString(tagRE.ReplaceAllString(masked, " "), " ")
		for _, line := range strings.Split(visible, "\n") {
			if letterRE.MatchString(line) {
				t.Errorf("%s: literal text %q", f, strings.TrimSpace(line))
			}
		}
	}
}

// TestMessageKeys checks that every key the templates and handlers use
// exists in the English catalog.
func TestMessageKeys(t *testing.T) {
	cat, err := i18n.Load()
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	files, _ := fs.Glob(templateFS, "templates/*.html")
	for _, f := range files {
		src, _ := fs.ReadFile(templateFS, f)
		for _, m := range tKeyRE.FindAllStringSubmatch(string(src), -1) {
			keys = append(keys, m[1])
		}
	}
	goKeyRE := regexp.MustCompile(`"((?:approve|login|dblogin|logins|restore|error|keycheck|status|session|sessions|private|options|databases|tab|editor|newkey|newsshkey|sshkey|newpgpkey|pgpkey|dbpw|item|keypw|create|import|ca|rev|crlgen|renew|oid|trash|audit|converted|converting|methods|connector|passkeys|account|users|welcome|home|stats|newdb|inspect|setup|acme)\.[a-z_.]*[a-z])"`)
	gofiles, _ := filepath.Glob("*.go")
	for _, f := range gofiles {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, _ := os.ReadFile(f)
		for _, m := range goKeyRE.FindAllStringSubmatch(string(src), -1) {
			switch m[1] {
			case "restore.done", "restore.account", "restore.account.done", "restore.invite": // begin keys (.Data.Texts)
			default:
				keys = append(keys, m[1])
			}
		}
	}
	for _, tab := range append(tabs, "options") {
		keys = append(keys, "tab."+tab)
	}
	for _, cols := range columns {
		for _, c := range cols {
			keys = append(keys, c.Label)
		}
	}
	for _, o := range optionKeys {
		keys = append(keys, o.label)
	}
	for _, st := range []store.Status{store.Supported, store.Upgradable, store.Outdated, store.Newer, store.Legacy, store.Invalid, store.Missing} {
		keys = append(keys, "dbstatus."+string(st))
		if !st.Openable() {
			keys = append(keys, "dbstatus.help."+string(st))
		}
	}
	for _, k := range []string{"key", "cert", "request", "crl", "template"} {
		keys = append(keys, "kind."+k)
	}
	for _, k := range []string{"unknown", "imported", "generated", "transformed", "token", "legacy_db", "renewed"} {
		keys = append(keys, "source."+k)
	}
	for _, r := range []string{"unspecified", "keyCompromise", "CACompromise", "affiliationChanged", "superseded",
		"cessationOfOperation", "certificateHold", "removeFromCRL", "privilegeWithdrawn", "AACompromise"} {
		keys = append(keys, "reason."+r)
	}
	keys = append(keys, "val.yes", "val.no")
	for _, k := range []string{"accounts", "orders", "eab"} {
		keys = append(keys, "acme."+k+".title.of")
	}
	for _, k := range []string{"valid", "disabled", "deactivated"} {
		keys = append(keys, "acme.account.status."+k)
	}
	for _, k := range acmeOrderStates {
		keys = append(keys, "acme.status."+k, "acme.order.help."+k)
	}
	keys = append(keys, "acme.status.processing", "acme.status.deactivated", "acme.status.expired", "acme.name.dns", "acme.name.ip")
	for _, t := range acme.ChallengeTypes {
		keys = append(keys, "connector.acme.challenge."+t)
	}
	for _, t := range connectorTypes {
		keys = append(keys, "connector.type."+t, "connector.new."+t, "connector.heading.new."+t, "connector.heading.edit."+t)
	}
	for _, k := range statusOrder {
		keys = append(keys, "stats.status."+k)
	}
	for _, h := range pki.HashChoices {
		keys = append(keys, "hash."+h)
	}
	for _, k := range []string{"attribute", "extension", "eku", "signature", "curve", "policy", "other"} {
		keys = append(keys, "oid.kind."+k)
	}
	for _, k := range []string{"keyfor", "haskey", "samekey", "samereq", "issuedby", "issued", "maybeby", "maybeissued", "same"} {
		keys = append(keys, "inspect.rel."+k)
	}
	for _, k := range []string{"file", "pkcs8", "spki", "container"} {
		keys = append(keys, "inspect.view."+k)
	}
	for _, k := range []string{"cert", "request", "template"} {
		keys = append(keys, "editor.title."+k, "editor.heading."+k, "editor.create."+k)
	}
	for _, k := range []string{"key", "cert", "request", "crl", "template"} {
		keys = append(keys, "actions.delete.warn."+k)
	}
	for _, k := range []string{"created", "saved", "keypw", "revoked", "unrevoked"} {
		keys = append(keys, "item.notice."+k)
	}
	for _, k := range []string{"noname", "extract", "keypass", "torequest", "totemplate"} {
		keys = append(keys, "item.error."+k)
	}
	for _, u := range []string{"%", "D", "W"} {
		keys = append(keys, "unit.sym."+u)
	}
	for _, f := range sshFlavors {
		keys = append(keys, "sshkey.flavor."+f, "sshkey.flavor."+f+".help")
	}
	for _, f := range pgpFlavors {
		keys = append(keys, "pgpkey.flavor."+f, "pgpkey.flavor."+f+".help")
	}
	for _, v := range pgpVersions {
		keys = append(keys, "pgpkey.version."+v)
	}
	for _, e := range pgpExpiries {
		keys = append(keys, "pgpkey.expiry."+e)
	}
	for _, u := range append(pgpUsages, codec.PGPCertify) {
		keys = append(keys, "pgpkey.usage."+u)
	}
	for _, n := range []string{"created", "subkey", "removed"} {
		keys = append(keys, "pgpkey.notice."+n)
	}
	for _, a := range []string{"database.create", "database.import", "database.unlock", "database.unlock_failed", "database.lock",
		"database.password", "database.options", "database.dump", "backup.purge", "key.generate", "key.extract",
		"key.password_set", "key.password_reset", "key.export", "key.upgrade", "request.create", "request.signed",
		"cert.issue", "cert.renew", "cert.revoke", "cert.unrevoke", "ca.revocation", "ca.revocation_delete",
		"ca.properties", "crl.generate", "item.rename", "item.trash", "item.restore", "item.purge", "items.import",
		"pgp.generate", "pgp.create", "pgp.subkey", "pgp.remove", "template.save",
		"method.add", "method.remove", "method.rename", "method.password", "method.clone_warning",
		"backupcode.generate", "backupcode.used", "backupcode.restore", "database.rekey", "database.kdf",
		"connector.create", "connector.update", "connector.delete", "connector.enable", "connector.disable",
		"connector.password", "est.enroll", "est.reenroll", "est.rejected",
		"acme.account_create", "acme.account_bind", "acme.account_key", "acme.account_disable", "acme.account_enable",
		"acme.account_deactivate", "acme.account_delete", "acme.eab_create", "acme.eab_delete", "acme.issue", "acme.revoke",
		"acme.order_accept", "acme.order_reject", "acme.order_delete", "acme.renew", "acme.authorization_deactivate",
		"audit.key", "audit.verify", "audit.export", "crl.auto_failed", "key.unlock_failed", "database.background_on",
		"database.background_off", "database.approve", "server.start", "server.stop", "server.login", "server.login_failed", "server.logout",
		"server.passkey_add", "server.passkey_remove", "server.passkey_clone_warning", "server.passkey_rename", "server.password_change", "server.password_remove",
		"server.backup_code", "server.backup_code_remove", "server.restore", "server.user_setup", "server.user_reset", "server.session_refused", "server.database_create",
		"server.database_upload", "server.database_import", "ocsp.responder", "ocsp.mode"} {
		if audit.Category(a) == "" {
			t.Errorf("the audit action %s has no category", a)
		}
		keys = append(keys, "audit.action."+a)
	}
	for _, m := range db.OCSPModes {
		keys = append(keys, "ca.ocsp.mode."+m)
	}
	for _, st := range []store.OCSPStatus{store.OCSPReady, store.OCSPPending, store.OCSPOwnPass, store.OCSPNoKey, store.OCSPExpired,
		store.OCSPOff, "nobg", "nolistener"} {
		keys = append(keys, "ca.ocsp."+string(st))
	}
	for _, c := range audit.Categories {
		keys = append(keys, "audit.category."+c)
	}
	for _, p := range []string{audit.ProblemGap, audit.ProblemHash, audit.ProblemSeal, audit.ProblemUnsealed, audit.ProblemTail,
		store.ProblemAuditKey} {
		keys = append(keys, "audit.problem."+p)
	}
	for _, m := range ruleModes {
		keys = append(keys, "connector.mode."+m)
	}
	for _, p := range []string{"disabled", "not_background", "label_conflict", "config", "unsupported", store.ConnCAMissing,
		store.ConnCANotCA, store.ConnCAExpired, store.ConnCAKey} {
		keys = append(keys, "connector.problem."+p)
	}
	keys = append(keys, "connector.type."+db.ConnectorEST, "connector.proxy."+proxyUntrusted, "connector.proxy."+proxyScheme)
	for _, t := range vault.SlotTypes {
		keys = append(keys, "methods.type."+t)
	}
	for n := range methodNotices {
		keys = append(keys, "methods.notice."+n)
	}
	for e := range methodErrors {
		keys = append(keys, "methods.error."+e)
	}
	// What differs between a database and an account (.Data.Texts).
	for _, t := range []string{"methods", "logins"} {
		for _, k := range []string{"new.title", "new.intro", "addkey.help", "backup.help", "remove.text", "remove.help", "remove.lastpassword", "error.last"} {
			keys = append(keys, t+"."+k)
		}
	}
	for _, k := range accountMethodKinds {
		keys = append(keys, "methods.new."+k, "logins.new."+k+".help")
	}
	for _, t := range []string{"restore", "restore.account", "restore.invite"} {
		for _, k := range []string{"heading", "intro", "choose", "new.password.help", "leave", "leave.help"} {
			keys = append(keys, t+"."+k)
		}
		if t != "restore.invite" {
			for _, k := range []string{"removed", "removed.none", "others", "others.help", "reminder", "done.text", "done.new", "done.removed",
				"done.rekey", "done.open", "done.methods"} {
				keys = append(keys, t+"."+k)
			}
		}
	}
	for _, k := range restoreKinds {
		keys = append(keys, "restore.new."+k, "restore.submit."+k, "restore.invite.submit."+k)
	}
	keys = append(keys, "restore.error.cancelled", "restore.invite.error.cancelled")
	for _, n := range profileNotices {
		keys = append(keys, n)
	}
	for _, ps := range []pickerSpec{certKeys, sshKeys, pgpKeys} {
		for _, f := range ps.Families {
			keys = append(keys, f.Label, f.Note)
			if f.Works != "" {
				keys = append(keys, f.Works)
			}
		}
		for _, w := range ps.Works {
			keys = append(keys, w)
		}
	}
	keys = append(keys, "list.notice.deleted", "list.error.delete", "expert.switch.on", "expert.switch.off")
	keys = append(keys, "trash.notice.restored", "trash.notice.purged", "trash.error", "converted.done",
		"keypw.error.mismatch", "keypw.error.current", "list.deleted.notice",
		"converted.ownpass", "dump.error.password", "converting.title")
	for _, k := range keys {
		if !cat.Has(k) {
			t.Errorf("message key %q missing from locales/en.json", k)
		}
	}
}
