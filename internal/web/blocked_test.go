package web

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	acmeclient "golang.org/x/crypto/acme"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/store"
	"github.com/mailsvb/openkca/internal/tmpl"
)

// TestBindingKeyPages: options when creating and changing a key, then
// revoking it with its account and certificate.
func TestBindingKeyPages(t *testing.T) {
	ctx := context.Background()
	fx := newACMEFixture(t)
	page := fx.create(url.Values{"a.eab": {"1"}})
	c, _ := fx.connector()
	c.Profiles = append(c.Profiles, db.ACMEProfile{Name: "short", CAID: fx.caID, Validity: tmpl.Validity{N: 7}})
	if err := fx.bg.Get("dev").Handle.SaveConnector(ctx, c, ""); err != nil {
		t.Fatal(err)
	}
	form := fx.get(page + "/eab")
	fx.wants("form", form, `name="expires"`, `name="accounts"`, `name="names"`, `name="profile" value="short"`)
	for what, tt := range map[string]struct {
		v    url.Values
		want string
	}{
		"past":     {url.Values{"expires": {"2020-01-01"}}, "Enter a date in the future"},
		"no date":  {url.Values{"expires": {"soon"}}, "Enter a date in the future"},
		"accounts": {url.Values{"accounts": {"0"}}, "Enter a number of accounts"},
		"names":    {url.Values{"names": {"a b_c"}}, "The allowed names are wrong"},
	} {
		tt.v.Set("keyname", "x")
		if r, b := fx.post(page+"/eab", tt.v); r.StatusCode != http.StatusBadRequest || !strings.Contains(b, tt.want) {
			t.Errorf("%s: %d", what, r.StatusCode)
		}
	}
	day := time.Now().AddDate(0, 1, 0).UTC().Format(time.DateOnly)
	r, b := fx.post(page+"/eab", url.Values{"keyname": {"lab"}, "expires": {day}, "accounts": {"2"},
		"names": {"*.Lab.internal, 10.1.2.3/8"}, "profile": {"short"}})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("create: %d", r.StatusCode)
	}
	keys, err := fx.bg.Get("dev").Handle.DB.ACME().EABKeys(ctx, c.ID)
	if err != nil || len(keys) != 1 {
		t.Fatal(len(keys), err)
	}
	k := keys[0]
	if k.MaxAccounts != 2 || k.Expires.UTC().Format(time.DateOnly) != day || strings.Join(k.Names, " ") != "*.lab.internal 10.0.0.0/8" ||
		strings.Join(k.Profiles, " ") != "short" {
		t.Errorf("stored %+v", k)
	}
	fx.wants("list", b, "0 of 2", "Active")
	secret, err := base64.RawURLEncoding.DecodeString(passwordRE.FindStringSubmatch(strings.ReplaceAll(b, ` id="eab-secret"`, ""))[1])
	if err != nil {
		t.Fatal(err)
	}
	cl := fx.client()
	if _, err := cl.Register(ctx, &acmeclient.Account{ExternalAccountBinding: &acmeclient.ExternalAccountBinding{KID: k.UUID, Key: secret}}, acmeclient.AcceptTOS); err != nil {
		t.Fatal(err)
	}
	if _, err := cl.AuthorizeOrder(ctx, acmeclient.DomainIDs("nas.internal")); err == nil || !strings.Contains(err.Error(), "binding key") {
		t.Errorf("an order for another name: %v", err)
	}

	// Changed: what the page shows is what it saves.
	one := page + "/eab/" + k.UUID
	v := formValues(t, fx.get(one), "eabkey")
	if v.Get("names") != "*.lab.internal, 10.0.0.0/8" || v.Get("expires") != day || v.Get("accounts") != "2" || v.Get("profile") != "short" {
		t.Errorf("form %v", v)
	}
	v.Set("names", "")
	v.Set("keyname", "lab 2")
	fx.wants("changed", fx.follow(one+"/change", v), "lab 2")
	v.Set("names", "a b_c")
	if r, b := fx.post(one+"/change", v); r.StatusCode != http.StatusBadRequest || !strings.Contains(b, "The allowed names are wrong") {
		t.Errorf("wrong change: %d", r.StatusCode)
	}
	if _, err := cl.AuthorizeOrder(ctx, acmeclient.DomainIDs("nas.internal")); err != nil {
		t.Errorf("after the change: %v", err)
	}
	// A key with accounts is revoked, not deleted.
	view := fx.get(one)
	fx.wants("key", view, "dlg-revoke")
	if strings.Contains(view, "dlg-delete") {
		t.Error("a key with an account can be deleted")
	}
	fx.wants("deleted anyway", fx.follow(one+"/delete", url.Values{}), "the state has changed")
	fx.wants("row menu", fx.get(one+"/menu?back="+url.QueryEscape(page+"/eab")), "data-rowmenu-items", "row-revoke")
	view = fx.follow(one+"/revoke", url.Values{"revoke": {"1"}})
	fx.wants("revoked", view, "Revoked", "1 / 0")
	if strings.Contains(view, "dlg-revoke") {
		t.Error("revoked twice")
	}
	fx.wants("account", fx.get(page+"/accounts/"+fx.account().UUID), "binding key")
	if _, err := cl.AuthorizeOrder(ctx, acmeclient.DomainIDs("nas.internal")); err == nil || !strings.Contains(err.Error(), "was revoked") {
		t.Errorf("an order after revoking: %v", err)
	}
	fx.wants("audit log", fx.get("/db/dev/audit"), "lab 2")
}

// TestBlockedPages: a certificate revoked as compromised takes its key and,
// if asked to, the other certificates with the same key along.
func TestBlockedPages(t *testing.T) {
	ctx := context.Background()
	fx := newACMEFixture(t)
	h, kr := fx.bg.Get("dev").Handle, fx.bg.Get("dev").Keyring()
	issue := func(name string, key int64) int64 {
		t.Helper()
		p := store.IssueParams{Name: name, Subject: []pki.DNAttr{{Name: "CN", Value: name}}, KeyID: key, SignerID: fx.caID,
			NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().AddDate(0, 1, 0), Hash: "sha256", Ext: pki.ExtSpec{SubKey: true}}
		if key == 0 {
			p.NewKey = &pki.KeySpec{Type: "EC", Curve: "P-256"}
		}
		id, err := h.Issue(ctx, p, kr)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	item := func(id int64) string { return "/db/dev/item/" + strconv.FormatInt(id, 10) }
	one := issue("one", 0)
	snap, err := h.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	key := certByID(snap, one).KeyID
	two, three := issue("two", key), issue("three", 0)
	fx.wants("empty list", fx.get("/db/dev/blocked"), "No key is blocked.")
	fx.wants("keys", fx.get("/db/dev/keys"), "/db/dev/blocked")

	fx.wants("revoke dialog", between(fx.get(item(one)+"?dialog=revoke"), `id="dlg-revoke"`, "</dialog>"), "with the same key (1)", ">two<", `name="samekey"`)
	fx.follow(item(one)+"/revoke", url.Values{"reason": {"1"}, "samekey": {"1"}})
	list, err := h.DB.BlockedKeys(ctx)
	if err != nil || len(list) != 1 {
		t.Fatal(len(list), err)
	}
	entry := "/db/dev/blocked/" + strconv.FormatInt(list[0].ID, 10)
	fx.wants("list", fx.get("/db/dev/blocked"), entry, "revoked as compromised")
	fx.wants("entry", fx.get(entry), item(one), item(two), list[0].Serial)
	for _, id := range []int64{one, two, key} {
		fx.wants("item", fx.get(item(id)), "The key is blocked", entry)
	}
	if snap, _ = h.Snapshot(ctx); len(snap.Revocations) != 2 {
		t.Errorf("%d revocations", len(snap.Revocations))
	}

	// No other certificate for the key.
	r, _ := fx.post(item(two)+"/renew", url.Values{"notbefore": {time.Now().Format("2006-01-02T15:04")}, "notafter": {time.Now().AddDate(0, 1, 0).Format("2006-01-02T15:04")}})
	if l := r.Header.Get("Location"); !strings.Contains(l, "blocked.error.key") {
		t.Errorf("renewing leads to %q", l)
	}

	// By hand, for a key whose certificate stays valid at first.
	fx.wants("block dialog", between(fx.get(item(three)+"?dialog=block"), `id="dlg-block"`, "</dialog>"), ">three<", `name="revoke"`)
	fx.wants("blocked", fx.follow(item(three)+"/block", url.Values{}), "The key is blocked")
	list, _ = h.DB.BlockedKeys(ctx)
	if len(list) != 2 {
		t.Fatalf("%d blocked keys", len(list))
	}
	for _, k := range list {
		if k.Reason == db.BlockedManual {
			entry = "/db/dev/blocked/" + strconv.FormatInt(k.ID, 10)
		}
	}
	fx.wants("entry by hand", fx.get(entry), "Blocked by hand", item(three), "dlg-revoke")
	view := fx.follow(entry+"/revoke", url.Values{})
	fx.wants("its certificates revoked", view, "Certificates revoked: 1.")
	if strings.Contains(view, "dlg-revoke") {
		t.Error("nothing is left to revoke")
	}
	fx.wants("unblocked", fx.follow(entry+"/unblock", url.Values{}), "not blocked any more")
	if _, err := h.Issue(ctx, store.IssueParams{Name: "again", Subject: []pki.DNAttr{{Name: "CN", Value: "again"}}, KeyID: certByID(snap, three).KeyID,
		SignerID: fx.caID, NotBefore: time.Now(), NotAfter: time.Now().AddDate(0, 1, 0), Hash: "sha256"}, kr); err != nil {
		t.Errorf("after unblocking: %v", err)
	}
	fx.wants("audit log", fx.get("/db/dev/audit"), "Key blocked", "Key unblocked")
	for _, p := range []string{entry, "/db/dev/blocked/x"} {
		if r, err := fx.c.Get(fx.ts.URL + p); err != nil || r.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s: %v %v", p, r.StatusCode, err)
		}
	}
	// A blocked CA is marked and signs nothing.
	connector := fx.create(nil)
	fx.follow(item(fx.caID)+"/block", url.Values{})
	fx.wants("connector of a blocked CA", fx.get(connector), "Inactive: the CA&#39;s key is blocked")
}

func TestESTBlocked(t *testing.T) {
	ctx := context.Background()
	fx := newESTFixture(t)
	pass := fx.createConnector(t, nil)
	csr, _ := newCSR(t, pki.KeySpec{Type: "EC", Curve: "P-256"}, "dev1.example.com")
	enroll := func() (*http.Response, string) {
		r := estPost(t, fx.ts.Client(), fx.ts.URL+"/.well-known/est/"+fx.label+"/simpleenroll", "est", pass, csr)
		return r, body(t, r)
	}
	r, b := enroll()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("%d %s", r.StatusCode, b)
	}
	h := fx.bg.Get("dev").Handle
	snap, _ := h.Snapshot(ctx)
	for _, c := range snap.Certs {
		if c.ID != fx.caID {
			if _, err := h.BlockKey(ctx, c.ID, false); err != nil {
				t.Fatal(err)
			}
		}
	}
	if r, b := enroll(); r.StatusCode != http.StatusForbidden || !strings.Contains(b, "new key") {
		t.Errorf("a blocked key: %d %s", r.StatusCode, b)
	}
}
