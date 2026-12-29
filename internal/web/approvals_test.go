package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/audit"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/session"
)

// approveAll gives every critical request the approval it needs, for tests
// about something else; the switch it returns turns that off again.
func approveAll(ts *httptest.Server) *atomic.Bool {
	on := new(atomic.Bool)
	on.Store(true)
	srv := ts.Config.Handler.(*Server)
	itemRE := regexp.MustCompile(`^item/(\d+)/(?:ssh|pgp)$`)
	ts.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rest, isDB := strings.CutPrefix(r.URL.Path, "/db/")
		name, path, _ := strings.Cut(rest, "/")
		ss := srv.auth.Look(sessionToken(r))
		if !on.Load() || !isDB || r.Method != http.MethodPost || ss == nil {
			srv.ServeHTTP(w, r)
			return
		}
		b, _ := io.ReadAll(r.Body)
		v, _ := url.ParseQuery(string(b))
		action := ""
		switch m := itemRE.FindStringSubmatch(path); {
		case m != nil:
			action = exportPrefix + m[1]
		case path == "export":
			action = exportAction(formIDs(v["id"]))
		case path == "webauthn/register/begin":
			action = actAddKey
		case path == "webauthn/server/begin":
			action = actAddServerPasskey
		case path == actDump, strings.HasPrefix(path, methodPrefix):
			action = path
		}
		if ds := srv.dbs.Look(ss.ID, name); ds != nil && action != "" {
			v.Set("approval", ds.Approve(action))
			b = []byte(v.Encode())
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.ContentLength = int64(len(b))
		}
		r.Body = io.NopCloser(bytes.NewReader(b))
		srv.ServeHTTP(w, r)
	})
	return on
}

// getJSON asks for JSON and returns the status and the answer.
func getJSON(t *testing.T, c *http.Client, u string) (int, map[string]any) {
	t.Helper()
	r, err := c.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	json.Unmarshal([]byte(body(t, r)), &out)
	return r.StatusCode, out
}

// TestApprovals: a login, however recent, takes out no private key and
// changes no unlock method. An approval allows one action, on one item,
// once, and only for who has its token.
func TestApprovals(t *testing.T) {
	ts, srv := newTestServer(t)
	c, csrf, form := loginBrowser(t, ts)
	form("/", url.Values{"name": {"ap"}, "password": {"password1"}, "password2": {"password1"}})
	form("/db/ap/login", url.Values{"password": {"password1"}})
	for _, n := range []string{"first <b>", "second"} {
		form("/db/ap/new/key", url.Values{"name": {n}, "type": {"EC:P-256"}})
	}
	ds := srv.dbs.Look(srv.auth.List()[0].ID, "ap")
	snap, err := ds.Handle.Snapshot(t.Context())
	if err != nil || len(snap.Keys) != 2 {
		t.Fatalf("keys: %v %d", err, len(snap.Keys))
	}
	k1, k2 := snap.Keys[0].ID, snap.Keys[1].ID
	if snap.Keys[0].Name != "first <b>" {
		k1, k2 = k2, k1
	}
	ms, _ := ds.Handle.Methods(t.Context())
	pw := ms[0].UUID

	approve := func(action string) string {
		t.Helper()
		st, out, raw := postJSON(t, c, ts.URL+"/db/ap/auth", csrf, "application/x-www-form-urlencoded",
			[]byte(url.Values{"password": {"password1"}, "approve": {action}}.Encode()))
		tok, _ := out["approval"].(string)
		if st != http.StatusOK || tok == "" {
			t.Fatalf("approving %s: %d %s", action, st, raw)
		}
		return tok
	}
	dump := func(tok string) bool {
		t.Helper()
		r := form("/db/ap/dump", url.Values{"password": {"x"}, "password2": {"x"}, "dialog": {"dump"}, "approval": {tok}})
		body(t, r)
		if r.StatusCode != http.StatusOK && !strings.Contains(loc(r), "reauth=1&approve=dump") {
			t.Fatalf("dump: %d %s", r.StatusCode, loc(r))
		}
		return r.StatusCode == http.StatusOK
	}
	if dump("") {
		t.Fatal("a fresh login dumps the database")
	}
	// A confirmation for the options is no approval.
	if st, out, _ := postJSON(t, c, ts.URL+"/db/ap/auth", csrf, "application/x-www-form-urlencoded", []byte("password=password1")); st != http.StatusOK || out["approval"] != "" {
		t.Fatalf("confirmation without an action: %d %v", st, out)
	}
	if !ds.Confirmed() || dump("") {
		t.Fatal("a confirmed session dumps the database")
	}
	tok := approve(actDump)
	if !dump(tok) || dump(tok) {
		t.Fatal("an approval does not hold exactly once")
	}
	if dump(approve(actAddPassword)) {
		t.Fatal("the approval of another action is taken")
	}

	// Exports: just the approved item, in every form of download.
	ssh := func(id int64, tok string) int {
		r := form(fmt.Sprintf("/db/ap/item/%d/ssh", id), url.Values{"approval": {tok}})
		body(t, r)
		return r.StatusCode
	}
	if st := ssh(k2, approve(exportAction([]int64{k1}))); st != http.StatusSeeOther {
		t.Errorf("another key with the approval: %d", st)
	}
	if st := ssh(k1, approve(exportAction([]int64{k1}))); st != http.StatusOK {
		t.Errorf("the approved key: %d", st)
	}
	if a, b := exportAction([]int64{9, 3, 9}), exportAction([]int64{3, 9}); a != b || a != "export:3,9" {
		t.Errorf("export actions: %s %s", a, b)
	}

	// What the user reads, and what is not there to approve.
	ask := func(action string) (int, map[string]any) {
		st, out := getJSON(t, c, ts.URL+"/db/ap/auth?approve="+url.QueryEscape(action))
		return st, out
	}
	if st, out := ask(exportAction([]int64{k1, k2})); st != http.StatusOK || out["confirmed"] != false ||
		!strings.Contains(out["text"].(string), "first <b>, second") && !strings.Contains(out["text"].(string), "second, first <b>") {
		t.Errorf("export of two keys: %d %v", st, out)
	}
	if _, out := ask(methodAction(pw, "remove")); !strings.Contains(fmt.Sprint(out["text"]), ms[0].Label) {
		t.Errorf("removing a method: %v", out)
	}
	for _, a := range []string{"export:", "export:999", "export:1;2", "methods/none/remove", methodAction(pw, "steal"), pw + "/remove", "options"} {
		if st, _ := ask(a); st != http.StatusNotFound {
			t.Errorf("%q can be asked for: %d", a, st)
		}
		if st, out, _ := postJSON(t, c, ts.URL+"/db/ap/auth", csrf, "application/x-www-form-urlencoded",
			[]byte(url.Values{"password": {"password1"}, "approve": {a}}.Encode())); st == http.StatusOK || out["approval"] != nil {
			t.Errorf("%q can be approved: %d %v", a, st, out)
		}
	}

	// Two passwords that differ are refused without an approval, and do
	// not use one up.
	tok = approve(actAddPassword)
	add := func(p2 string) string {
		return loc(form("/db/ap/methods/password", url.Values{"label": {"New"}, "password": {"password2"}, "password2": {p2}, "approval": {tok}}))
	}
	if l := add("password3"); !strings.Contains(l, "error=mismatch") {
		t.Errorf("mismatch: %s", l)
	}
	if l := add("password2"); !strings.Contains(l, "notice=added") {
		t.Errorf("after the mismatch: %s", l)
	}

	// Another session of the same user cannot use it.
	_, _, form2 := loginBrowser(t, ts)
	form2("/db/ap/login", url.Values{"password": {"password1"}})
	tok = approve(actDump)
	if r := form2("/db/ap/dump", url.Values{"password": {"x"}, "password2": {"x"}, "approval": {tok}}); r.StatusCode == http.StatusOK {
		t.Error("the approval of another session is taken")
	}
	// Nor can anyone after its time.
	session.ApproveFor = 0
	t.Cleanup(func() { session.ApproveFor = 2 * time.Minute })
	if dump(approve(actDump)) {
		t.Error("an old approval is taken")
	}

	// The audit log tells what was approved, and with what.
	es, _ := ds.Handle.FindAudit(t.Context(), audit.Filter{Category: "access", Limit: 50})
	var one *db.AuditEntry
	for i := range es {
		if es[i].Action == "database.approve" && es[i].ItemID == k1 {
			one = &es[i]
		}
	}
	if one == nil || !strings.Contains(one.Detail, "first <b>") || !strings.Contains(one.Detail, `password "`) {
		t.Errorf("audit log: %+v", es)
	}
}

// TestApprovalWithoutScript: the server asks for the approval, the page
// says what for, and its forms have it afterwards.
func TestApprovalWithoutScript(t *testing.T) {
	ts, _ := newTestServer(t)
	c, _, form := loginBrowser(t, ts)
	form("/", url.Values{"name": {"ap"}, "password": {"password1"}, "password2": {"password1"}})
	form("/db/ap/login", url.Values{"password": {"password1"}})
	form("/db/ap/new/key", url.Values{"name": {"web <b>"}, "type": {"EC:P-256"}})
	r, _ := c.Get(ts.URL + "/db/ap/keys")
	id := regexp.MustCompile(`/db/ap/item/(\d+)`).FindStringSubmatch(body(t, r))[1]
	r, _ = c.Get(ts.URL + "/db/ap/export?id=" + id)
	format := regexp.MustCompile(`<option value="(\d+)"[^>]*data-private>`).FindStringSubmatch(body(t, r))
	if format == nil {
		t.Fatal("no format with a private key")
	}
	v := func() url.Values { return url.Values{"id": {id}, "format": {format[1]}, "action": {"download"}} }
	l := loc(form("/db/ap/export", v()))
	r, _ = c.Get(ts.URL + l)
	page := body(t, r)
	if !strings.Contains(page, `id="reauth" aria-labelledby="reauth-h" open`) || !strings.Contains(page, "private key: web &lt;b&gt;") ||
		!strings.Contains(page, `name="approve" value="export:`+id+`"`) {
		t.Fatalf("%s does not ask", l)
	}
	back := regexp.MustCompile(`name="back" value="([^"]*)">\s*<input type="hidden" name="approve"`).FindStringSubmatch(page)[1]
	if l := loc(form("/db/ap/auth", url.Values{"password": {"wrong"}, "back": {back}, "approve": {"export:" + id}})); !strings.Contains(l, "approve=export%3A"+id+"&reauth_error=") {
		t.Errorf("a wrong password: %s", l)
	}
	l = loc(form("/db/ap/auth", url.Values{"password": {"password1"}, "back": {back}, "approve": {"export:" + id}}))
	r, _ = c.Get(ts.URL + l)
	tok := regexp.MustCompile(`data-approve="export:` + id + `"[^>]*>(?s:.*?)name="approval" value="([A-Z2-7]+)"`).FindStringSubmatch(body(t, r))
	if tok == nil {
		t.Fatalf("%s: the form has no approval", l)
	}
	w := v()
	w.Set("approval", tok[1])
	if r := form("/db/ap/export", w); r.StatusCode != http.StatusOK || !strings.Contains(body(t, r), "PRIVATE KEY") {
		t.Errorf("approved: %d", r.StatusCode)
	}
	// What is gone meanwhile is not asked for.
	r, _ = c.Get(ts.URL + "/db/ap/methods?reauth=1&approve=" + url.QueryEscape("methods/none/remove"))
	if strings.Contains(body(t, r), `aria-labelledby="reauth-h" open`) {
		t.Error("the page asks to approve something that does not exist")
	}
}

// TestApprovalWithPasskey: the action is fixed when the ceremony starts.
func TestApprovalWithPasskey(t *testing.T) {
	ts, srv := newWebAuthnServer(t)
	c, csrf, form := loginBrowser(t, ts)
	form("/", url.Values{"name": {"wa"}, "password": {"password1"}, "password2": {"password1"}})
	form("/db/wa/login", url.Values{"password": {"password1"}})
	const urlenc = "application/x-www-form-urlencoded"
	if _, out := getJSON(t, c, ts.URL+"/db/wa/auth?approve=dump"); out["key"] != false {
		t.Errorf("opened with a password, but asks for a key: %v", out)
	}
	begin := func(tok string) (int, string) {
		st, _, raw := postJSON(t, c, ts.URL+"/db/wa/webauthn/register/begin", csrf, urlenc,
			[]byte(url.Values{"type": {"passkey"}, "label": {"Mac"}, "approval": {tok}}.Encode()))
		return st, string(raw)
	}
	if st, _ := begin(""); st != http.StatusForbidden {
		t.Fatalf("a passkey without an approval: %d", st)
	}
	_, out, _ := postJSON(t, c, ts.URL+"/db/wa/auth", csrf, urlenc, []byte("password=password1&approve=methods/key"))
	st, raw := begin(out["approval"].(string))
	if st != http.StatusOK {
		t.Fatalf("approved passkey: %d %s", st, raw)
	}
	k := newSoftKey(true, false)
	if st, out, _ := postJSON(t, c, ts.URL+"/db/wa/webauthn/register/finish", csrf, "application/json", k.create(t, []byte(raw))); st != http.StatusOK || out["redirect"] == nil {
		t.Fatalf("adding the passkey: %d %v", st, out)
	}

	if st, _, _ := postJSON(t, c, ts.URL+"/db/wa/webauthn/confirm/begin", csrf, urlenc, []byte("approve=nonsense")); st != http.StatusNotFound {
		t.Errorf("an unknown action: %d", st)
	}
	_, _, opts := postJSON(t, c, ts.URL+"/db/wa/webauthn/confirm/begin", csrf, urlenc, []byte("approve=dump"))
	st, out, _ = postJSON(t, c, ts.URL+"/db/wa/webauthn/confirm/finish?approve=methods/password", csrf, "application/json", k.get(t, opts))
	if st != http.StatusOK {
		t.Fatalf("confirming with the passkey: %d %v", st, out)
	}
	ds := srv.dbs.Look(srv.auth.List()[0].ID, "wa")
	if !ds.TakeApproval(out["approval"].(string), actDump) {
		t.Error("the passkey did not approve what the ceremony started with")
	}

	// Opened with the passkey: the page asks for it at once.
	form("/db/wa/logout", url.Values{})
	_, _, opts = postJSON(t, c, ts.URL+"/db/wa/webauthn/login/begin", csrf, "", nil)
	postJSON(t, c, ts.URL+"/db/wa/webauthn/login/finish", csrf, "application/json", k.get(t, opts))
	if _, out := getJSON(t, c, ts.URL+"/db/wa/auth?approve=dump"); out["key"] != true {
		t.Errorf("opened with a passkey: %v", out)
	}
}
