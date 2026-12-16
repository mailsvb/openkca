package web

import (
	"html"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var (
	menuEntryRE = regexp.MustCompile(`(?s)<(?:a|button)[^>]*class="menu-item[^>]*>.*?</(?:a|button)>`)
	menuHrefRE  = regexp.MustCompile(`href="([^"]*)"`)
	menuFormRE  = regexp.MustCompile(`(?s)<form method="post" action="([^"]*)">.*?</form>`)
	menuBackRE  = regexp.MustCompile(`(&amp;|\?)back=[^"&]*`)
)

// menuEntries lists a menu's entries: where they lead and what they say.
func menuEntries(s string) []string {
	var out []string
	// A form's entry leads to the form's address.
	s = menuFormRE.ReplaceAllStringFunc(s, func(f string) string {
		return strings.Replace(menuEntryRE.FindString(f), "<button", `<button href="`+menuFormRE.FindStringSubmatch(f)[1]+`"`, 1)
	})
	for _, e := range menuEntryRE.FindAllString(s, -1) {
		to := ""
		if m := menuHrefRE.FindStringSubmatch(e); m != nil {
			to = menuBackRE.ReplaceAllString(m[1], "")
		}
		out = append(out, to+" "+strings.TrimSpace(tagRE.ReplaceAllString(e, "")))
	}
	return out
}

func between(s, from, to string) string {
	_, s, ok := strings.Cut(s, from)
	if !ok {
		return ""
	}
	s, _, _ = strings.Cut(s, to)
	return s
}

// TestRowMenuEntries: the row menu of every item in an imported database
// has exactly the entries of the Options menu on the item's page, and
// every dialog an entry opens comes with it, under ids of its own.
func TestRowMenuEntries(t *testing.T) {
	ts, _ := newTestServer(t)
	c := client(t, ts)
	csrf := login(t, ts, c)
	get := func(path string) string {
		t.Helper()
		r, err := c.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		b := body(t, r)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", path, r.StatusCode)
		}
		return b
	}
	openRE := regexp.MustCompile(`data-open-dialog="([^"]+)"`)
	seen := map[string]bool{}
	for _, name := range []string{"sample", "variants"} {
		c.PostForm(ts.URL+"/db/"+name+".xdb/login", url.Values{"password": {"secret"}, "csrf": {csrf}})
		finishConversion(t, ts, c, name+".xdb")
		for _, tab := range []string{"certs", "keys", "requests", "templates", "crls"} {
			list := get("/db/" + name + "/" + tab)
			rows := regexp.MustCompile(`data-src="(/db/[a-z]+/item/\d+)/menu"`).FindAllStringSubmatch(list, -1)
			if n := strings.Count(list, `<tr class="`); len(rows) != n {
				t.Errorf("%s/%s: %d rows, %d row menus", name, tab, n, len(rows))
			}
			for _, m := range rows {
				page := menuEntries(between(get(m[1]), `<details class="menu keymenu">`, "</details>"))
				menu := get(m[1] + "/menu?back=" + url.QueryEscape("/db/"+name+"/"+tab+"?q=x"))
				row := menuEntries(between(menu, "<div data-rowmenu-items>", "<div data-rowmenu-dialogs>"))
				if len(page) < 3 || !slices.Equal(page, row) {
					t.Errorf("%s: page %q\nrow menu %q", m[1], page, row)
				}
				for _, o := range openRE.FindAllStringSubmatch(menu, -1) {
					if !strings.HasPrefix(o[1], "dlg-row-") || !strings.Contains(menu, `id="`+o[1]+`"`) {
						t.Errorf("%s: dialog %s missing or without its prefix", m[1], o[1])
					}
				}
				if strings.Contains(menu, "<html") || strings.Contains(menu, "[actions.") {
					t.Errorf("%s: not a fragment, or an untranslated key", m[1])
				}
				for _, e := range row {
					seen[e[strings.Index(e, " ")+1:]] = true
				}
			}
		}
	}
	// The databases hold each kind of item, so every kind of action shows.
	for _, want := range []string{"Revoke", "Renew", "Check", "Password", "Sign", "Duplicate", "Issue a certificate with this CA", "Export"} {
		if !seen[want] {
			t.Errorf("no row menu offers %q", want)
		}
	}
}

// TestRowMenuReturns: an action started from a row returns to the table
// with its search, a failed dialog is named for app.js, and an address
// outside the database is not followed.
func TestRowMenuReturns(t *testing.T) {
	post, get := uiClient(t, "rm")
	id := idFrom(t, post("/db/rm/new/key", url.Values{"name": {"alpha"}, "type": {"EC:P-256"}}))
	item, list := "/db/rm/item/"+id, "/db/rm/keys?q=al"
	loc := func(path string, v url.Values) string {
		t.Helper()
		return post(path, v).Header.Get("Location")
	}
	if m := get(item + "/menu?back=" + url.QueryEscape(list+"&notice=saved")); !strings.Contains(m, `name="back" value="/db/rm/keys?q=al`) {
		t.Error("the menu's forms do not carry the table's page")
	}
	for _, bad := range []string{"https://evil.example/", "//evil.example", "/db/other/keys", "/db/rm//evil.example"} {
		if m := get(item + "/menu?back=" + url.QueryEscape(bad)); strings.Contains(m, `name="back"`) {
			t.Errorf("the menu takes %q as back", bad)
		}
		if l := loc(item+"/rename", url.Values{"name": {"alpha"}, "back": {bad}}); l != item+"?notice=saved" {
			t.Errorf("back %q leads to %q", bad, l)
		}
	}
	if l := loc(item+"/rename", url.Values{"name": {"alpha2"}, "back": {list + "&notice=revoked"}}); l != "/db/rm/keys?notice=saved&q=al" {
		t.Errorf("rename leads to %q", l)
	}
	if p := get("/db/rm/keys?notice=saved&q=al"); !strings.Contains(p, "alpha2") || !strings.Contains(p, "data-toast") || !strings.Contains(p, "Saved") {
		t.Error("the list does not show the new name and the notice")
	}
	if l := loc(item+"/rename", url.Values{"name": {""}, "back": {list}}); l != "/db/rm/keys?q=al&row="+id+"&rowdialog=rename&rowerror=item.error.noname" {
		t.Errorf("a failed rename leads to %q", l)
	}
	if m := get(item + "/menu?dialog=rename&error=item.error.noname"); !regexp.MustCompile(`id="dlg-row-rename"[^>]* open data-autoopen`).MatchString(m) ||
		!strings.Contains(m, `<p class="error" role="alert">`) {
		t.Error("the failed dialog does not come open with its error")
	}
	if l := loc(item+"/key-password", url.Values{"new": {"a"}, "new2": {"b"}, "back": {list}}); !strings.Contains(l, "rowdialog=password") {
		t.Errorf("a failed password change leads to %q", l)
	}
	if l := loc(item+"/delete", url.Values{"confirm": {"1"}, "back": {list}}); l != "/db/rm/keys?notice=deleted&q=al" {
		t.Errorf("delete leads to %q", l)
	}

	// The trash: one row's menu acts on that item only.
	other := idFrom(t, post("/db/rm/new/key", url.Values{"name": {"beta"}, "type": {"EC:P-256"}}))
	post("/db/rm/item/"+other+"/delete", url.Values{"confirm": {"1"}})
	if p := get("/db/rm/trash"); !strings.Contains(p, `data-src="/db/rm/trash/`+id+`/menu"`) || !strings.Contains(p, `col-actions`) {
		t.Error("the trash has no row menus")
	}
	m := get("/db/rm/trash/" + id + "/menu?back=" + url.QueryEscape("/db/rm/trash?q=a"))
	if strings.Count(m, `name="id" value="`+id+`"`) != 2 || strings.Contains(m, `value="`+other+`"`) ||
		!strings.Contains(m, `id="dlg-row-restore"`) || !strings.Contains(m, `id="dlg-row-purge"`) {
		t.Error("the trash menu lacks its dialogs for this item")
	}
	if l := loc("/db/rm/trash/purge", url.Values{"id": {id}, "confirm": {"1"}, "back": {"/db/rm/trash?q=a"}}); l != "/db/rm/trash?n=1&notice=purged&q=a" {
		t.Errorf("purge leads to %q", l)
	}
	if p := get("/db/rm/trash"); strings.Contains(p, "alpha2") || !strings.Contains(p, "beta") {
		t.Error("purge from a row took the wrong item")
	}
	if l := loc("/db/rm/trash/restore", url.Values{"id": {other}, "confirm": {"1"}, "back": {"/db/rm/trash"}}); l != "/db/rm/trash?n=1&notice=restored" {
		t.Errorf("restore leads to %q", l)
	}

	// Unlock methods: the entries of the only password.
	p := get("/db/rm/methods")
	row := between(p, "data-rowmenu>", "</td>")
	for _, want := range []string{"Rename", "Change password", "Remove"} {
		if !strings.Contains(row, want) {
			t.Errorf("the unlock method's menu lacks %q", want)
		}
	}
	if !strings.Contains(row, "disabled") || strings.Contains(p, `id="dlg-remove-`) {
		t.Error("the last password can be removed from its row")
	}
}

// TestRowMenuCA: revoking from the list, and the tables on a CA's pages.
func TestRowMenuCA(t *testing.T) {
	ts, _ := newTestServer(t)
	c := client(t, ts)
	csrf := login(t, ts, c)
	c.PostForm(ts.URL+"/db/sample.xdb/login", url.Values{"password": {"secret"}, "csrf": {csrf}})
	finishConversion(t, ts, c, "sample.xdb")
	get := func(path string) string {
		t.Helper()
		r, err := c.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		return html.UnescapeString(body(t, r))
	}
	post := func(path string, v url.Values) string {
		t.Helper()
		v.Set("csrf", csrf)
		r, err := c.PostForm(ts.URL+path, v)
		if err != nil {
			t.Fatal(err)
		}
		return r.Header.Get("Location")
	}
	// A certificate that can be revoked, and its CA.
	id, ca := "", ""
	for _, m := range regexp.MustCompile(`data-src="(/db/sample/item/\d+)/menu"`).FindAllStringSubmatch(get("/db/sample/certs"), -1) {
		p := get(m[1])
		if strings.Contains(p, `id="dlg-revoke"`) {
			id = m[1]
			ca = regexp.MustCompile(`<dt>Issuer</dt><dd><a href="([^"]+)"`).FindStringSubmatch(p)[1]
			break
		}
	}
	if id == "" {
		t.Fatal("no certificate to revoke")
	}
	if p := get(ca); !strings.Contains(p, `data-src="`+id+`/menu"`) {
		t.Error("the CA's issued certificates have no row menus")
	}
	if l := post(id+"/revoke", url.Values{"reason": {"0"}, "invaldate": {"nonsense"}, "back": {"/db/sample/certs"}}); !strings.Contains(l, "rowdialog=revoke&rowerror=ca.error.revoke") {
		t.Errorf("a failed revocation leads to %q", l)
	}
	if l := post(id+"/revoke", url.Values{"reason": {"0"}, "back": {"/db/sample/certs?view=plain"}}); l != "/db/sample/certs?notice=revoked&view=plain" {
		t.Errorf("revoke leads to %q", l)
	}
	p := get(ca + "/revocations")
	row := between(p, "data-rowmenu>", "</td>")
	if !strings.Contains(row, `href="`+id+`"`) || !strings.Contains(row, `name="action" value="delete"`) {
		t.Error("the revocation's menu lacks its certificate or Delete")
	}
	if l := post(id+"/unrevoke", url.Values{"back": {ca}}); l != ca+"?notice=unrevoked" {
		t.Errorf("unrevoke from the CA's page leads to %q", l)
	}
}

// TestRowMenuConnector: a connector's row menu has the entries of its page
// and returns to the list.
func TestRowMenuConnector(t *testing.T) {
	fx := newESTFixture(t)
	fx.createConnector(t, nil)
	c := client(t, fx.ts)
	csrf := login(t, fx.ts, c)
	post := func(path string, v url.Values) string {
		t.Helper()
		v.Set("csrf", csrf)
		r, err := c.PostForm(fx.ts.URL+path, v)
		if err != nil {
			t.Fatal(err)
		}
		return r.Header.Get("Location")
	}
	get := func(path string) string {
		t.Helper()
		r, err := c.Get(fx.ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		return body(t, r)
	}
	post("/db/dev/login", url.Values{"password": {"password1"}})
	const list = "/db/dev/connectors?q=dev"
	m := regexp.MustCompile(`data-src="(/db/dev/connectors/(\d+))/menu"`).FindStringSubmatch(get(list))
	if m == nil {
		t.Fatal("the connector has no row menu")
	}
	menu := get(m[1] + "/menu?back=" + url.QueryEscape(list))
	page := menuEntries(between(get(m[1]), `<details class="menu keymenu">`, "</details>"))
	row := menuEntries(between(menu, "<div data-rowmenu-items>", "<div data-rowmenu-dialogs>"))
	if len(page) != 4 || !slices.Equal(page, row) {
		t.Errorf("page %q\nrow menu %q", page, row)
	}
	if !strings.Contains(menu, `data-open-dialog="dlg-row-delete"`) || !strings.Contains(menu, `id="dlg-row-delete"`) {
		t.Error("the row menu lacks the delete dialog")
	}
	if l := post(m[1]+"/toggle", url.Values{"back": {list}}); l != list {
		t.Errorf("toggle leads to %q", l)
	}
	if l := post(m[1]+"/delete", url.Values{"confirm": {"wrong"}, "back": {list}}); l != "/db/dev/connectors?q=dev&row="+m[2]+"&rowdialog=delete&rowerror=connector.err.confirm" {
		t.Errorf("a failed delete leads to %q", l)
	}
	if l := post(m[1]+"/delete", url.Values{"confirm": {fx.label}, "back": {list}}); l != "/db/dev/connectors?n=1&notice=deleted&q=dev" {
		t.Errorf("delete leads to %q", l)
	}
}
