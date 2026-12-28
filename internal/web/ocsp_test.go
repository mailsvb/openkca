package web

import (
	"context"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
	"github.com/mailsvb/openkca/internal/store"
	"github.com/mailsvb/openkca/internal/vault"
)

// TestOCSPPages: new certificates name the OCSP responder by default only
// when it answers for their CA; the CA page says whether it does, issues a
// responder by hand and changes the setting.
func TestOCSPPages(t *testing.T) {
	ctx := context.Background()
	ts, srv := newTestServer(t)
	st := srv.store
	st.BaseURLs, st.OCSP = []string{"http://ca.example"}, true
	if err := st.Create(ctx, "pki", []byte("password1"), vault.Default); err != nil {
		t.Fatal(err)
	}
	c := client(t, ts)
	csrf := login(t, ts, c)
	r, _ := c.PostForm(ts.URL+"/db/pki/login", url.Values{"password": {"password1"}, "csrf": {csrf}})
	body(t, r)
	post := func(path string, v url.Values) (string, string) {
		t.Helper()
		v.Set("csrf", csrf)
		r, err := c.PostForm(ts.URL+path, v)
		if err != nil {
			t.Fatal(err)
		}
		return r.Header.Get("Location"), body(t, r)
	}
	get := func(path string) string {
		t.Helper()
		r, err := c.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		if r.StatusCode != http.StatusOK {
			t.Fatalf("%s: %s", path, r.Status)
		}
		return body(t, r)
	}
	const box, checked = `name="pubocsp" value="1"`, `name="pubocsp" value="1" checked`

	loc, _ := post("/db/pki/create/root-ca", url.Values{"action": {"create"}, "cn": {"Lab Root"}, "validity": {"20y"}, "keymode": {"new"}, "newkey": {"EC:P-256"}})
	root := itemIDRE.FindStringSubmatch(loc)[1]
	editor, profile := "/db/pki/new/cert?signer="+root, "/db/pki/create/tls-server?signer="+root
	leafForm := func(action string) url.Values {
		return url.Values{"action": {action}, "hosts": {"www.example.org"}, "issuer": {root},
			"validity": {"397d"}, "keymode": {"new"}, "newkey": {"EC:P-256"}, "pubocsp": {"1"}}
	}

	// Not kept open in the background: offered, not checked, with a warning
	// for who checks it.
	for _, p := range []string{editor, profile, "/db/pki/new/template"} {
		if b := get(p); !strings.Contains(b, box) || strings.Contains(b, checked) {
			t.Errorf("%s without the background", p)
		}
	}
	if _, b := post(profile, leafForm("review")); !strings.Contains(b, "does not answer for its CA now") {
		t.Error("no warning about a responder that does not answer")
	}
	if b := get("/db/pki/item/" + root); !strings.Contains(b, "off: this database is not kept open in the background") || strings.Contains(b, "http://ca.example/ocsp") {
		t.Error("CA page without the background")
	}

	// In the background: checked.
	if _, err := st.Configure(ctx, []store.Configured{{Label: "pki", Path: filepath.Join(st.Dir, "pki.okca"), Background: true}}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{editor, profile, "/db/pki/new/template"} {
		if b := get(p); !strings.Contains(b, checked) {
			t.Errorf("%s in the background", p)
		}
	}
	if _, b := post(profile, leafForm("review")); strings.Contains(b, "does not answer for its CA now") {
		t.Error("warning although the responder answers")
	}
	loc, _ = post(profile, leafForm("create"))
	leaf := itemIDRE.FindStringSubmatch(loc)[1]
	h, err := st.Acquire(ctx, "pki")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release()
	find := func(id string) *db.Cert {
		t.Helper()
		snap, err := h.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range snap.Certs {
			if itoa(int(c.ID)) == id {
				return c
			}
		}
		t.Fatal("no certificate", id)
		return nil
	}
	if x, _ := pki.ParseCertificate(find(leaf).DER); strings.Join(x.OCSPServer, " ") != "http://ca.example/ocsp" {
		t.Errorf("OCSP URLs %v", x.OCSPServer)
	}
	if b := get("/db/pki/item/" + leaf + "/renew"); !strings.Contains(b, checked) {
		t.Error("renewal does not pre-select OCSP")
	}
	if b := get("/db/pki/item/" + root); !strings.Contains(b, "starting: a responder certificate") {
		t.Error("CA page before the first responder")
	}

	// Issue by hand, first with the CA's key open to the keyring.
	if loc, _ := post("/db/pki/item/"+root+"/ocsp", url.Values{}); !strings.Contains(loc, "notice=ocspissued") {
		t.Fatal(loc)
	}
	b := get("/db/pki/item/" + root + "?notice=ocspissued")
	for _, want := range []string{"on: every request is answered at", "http://ca.example/ocsp", "OCSP responder certificate until", "A new OCSP responder certificate was issued."} {
		if !strings.Contains(b, want) {
			t.Errorf("CA page lacks %q", want)
		}
	}
	// then with a password of its own.
	kr, err := h.Unlock(ctx, []byte("password1"))
	if err != nil {
		t.Fatal(err)
	}
	if err := h.SetKeyPassword(ctx, find(root).KeyID, kr, nil, []byte("own password")); err != nil {
		t.Fatal(err)
	}
	if loc, _ := post("/db/pki/item/"+root+"/ocsp", url.Values{"keypass": {"wrong"}}); !strings.Contains(loc, "error=item.error.keypass") || !strings.Contains(loc, "dialog=ocsp") {
		t.Fatal(loc)
	}
	if b := get("/db/pki/item/" + root + "?dialog=ocsp"); !strings.Contains(b, "The CA key stays locked afterwards.") {
		t.Error("no dialog for the key's password")
	}
	if loc, _ := post("/db/pki/item/"+root+"/ocsp", url.Values{"keypass": {"own password"}}); !strings.Contains(loc, "notice=ocspissued") {
		t.Fatal(loc)
	}

	// The setting, in the CA's properties.
	if loc, _ := post("/db/pki/item/"+root+"/ca-properties", url.Values{"crldays": {"30"}, "template": {"0"}, "ocsp": {"nonsense"}}); !strings.Contains(loc, "error=") {
		t.Error("unknown setting accepted:", loc)
	}
	if loc, _ := post("/db/pki/item/"+root+"/ca-properties", url.Values{"crldays": {"30"}, "template": {"0"}, "ocsp": {"off"}}); !strings.Contains(loc, "notice=saved") {
		t.Fatal(loc)
	}
	if find(root).Authority.OCSP != db.OCSPOff {
		t.Fatal("setting not saved")
	}
	if b := get("/db/pki/item/" + root); !strings.Contains(b, "off: switched off for this CA") {
		t.Error("CA page with OCSP switched off")
	}
	if b := get(editor); strings.Contains(b, checked) {
		t.Error("pre-selected though switched off")
	}
	if b := get("/db/pki/audit"); !strings.Contains(b, "OCSP responder certificate issued") || !strings.Contains(b, "OCSP setting changed") {
		t.Error("not in the audit log")
	}

	// Without the publication server nothing is offered.
	st.OCSP = false
	if b := get(editor); strings.Contains(b, `type="checkbox" `+box) {
		t.Error("offered without the publication server")
	}
}
