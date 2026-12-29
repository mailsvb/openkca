package web

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

// chainOffRE matches the export form's chain switch when it is disabled.
var chainOffRE = regexp.MustCompile(`name="chain" value="1" disabled`)

func TestExportChainAndShow(t *testing.T) {
	ts, _ := newTestServer(t)
	approveAll(ts)
	c := client(t, ts)
	csrf := login(t, ts, c)
	send := func(path string, v url.Values, accept string) (*http.Response, string) {
		t.Helper()
		v.Set("csrf", csrf)
		req, _ := http.NewRequest("POST", ts.URL+path, strings.NewReader(v.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		r, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return r, body(t, r)
	}
	create := func(v url.Values) string {
		t.Helper()
		for k, x := range map[string]string{"subj.0.key": "CN", "subj.0.val": v.Get("name"), "keymode": "new", "newkey": "EC:P-256",
			"hash": "sha256", "notbefore": "2026-01-01T00:00", "validn": "1", "validunit": "y"} {
			v.Set(k, x)
		}
		r, _ := send("/db/cs/new/cert", v, "")
		_, id, ok := strings.Cut(r.Header.Get("Location"), "/item/")
		if !ok {
			t.Fatalf("create %s: %d", v.Get("name"), r.StatusCode)
		}
		id, _, _ = strings.Cut(id, "?")
		return id
	}
	send("/", url.Values{"name": {"cs"}, "password": {"password1"}, "password2": {"password1"}}, "")
	send("/db/cs/login", url.Values{"password": {"password1"}}, "")
	root := create(url.Values{"name": {"Root"}, "signer": {"self"}, "ca": {"1"}, "subkey": {"1"}, "ku.5": {"1"}})
	leaf := create(url.Values{"name": {"Leaf"}, "signer": {root}})
	export := func(id, format, action string, more ...string) (*http.Response, string) {
		t.Helper()
		v := url.Values{"id": {id}, "format": {format}, "action": {action}}
		for i := 0; i+1 < len(more); i += 2 {
			v.Set(more[i], more[i+1])
		}
		accept := ""
		if strings.HasPrefix(action, "show") {
			accept = "application/json"
		}
		return send("/db/cs/export", v, accept)
	}

	r, _ := c.Get(ts.URL + "/db/cs/export?id=" + leaf)
	if b := body(t, r); chainOffRE.MatchString(b) || strings.Count(b, " data-chain=") != 4 {
		t.Fatalf("the certificate's chain switch, %d formats with a chain", strings.Count(b, " data-chain="))
	}
	for _, x := range []struct {
		id, format, chain string
		certs             int
	}{{leaf, "1", "", 1}, {leaf, "1", "1", 2}, {leaf, "2", "", 2}, {root, "1", "1", 1}, {leaf, "6", "1", 1}} {
		r, b := export(x.id, x.format, "download", "chain", x.chain)
		if r.StatusCode != http.StatusOK || strings.Count(b, "BEGIN CERTIFICATE") != x.certs {
			t.Errorf("format %s, chain %q: %d, %d certificates, want %d", x.format, x.chain, r.StatusCode, strings.Count(b, "BEGIN CERTIFICATE"), x.certs)
		}
	}

	_, file := export(leaf, "1", "download", "chain", "1")
	for action, want := range map[string]string{"show-text": file, "show-base64": base64.StdEncoding.EncodeToString([]byte(file))} {
		r, b := export(leaf, "1", action, "chain", "1")
		var out map[string]string
		if err := json.Unmarshal([]byte(b), &out); err != nil || r.StatusCode != http.StatusOK || out["text"] != want || out["filename"] != "Leaf.pem" {
			t.Errorf("%s: %d %v %v", action, r.StatusCode, err, out)
		}
	}
	// Binary formats show as Base64 only.
	for format, name := range map[string]string{"13": "Leaf.cer", "8": "Leaf.p7b"} {
		_, file := export(leaf, format, "download")
		r, b := export(leaf, format, "show-base64")
		var out map[string]string
		if err := json.Unmarshal([]byte(b), &out); err != nil || r.StatusCode != http.StatusOK || out["text"] != base64.StdEncoding.EncodeToString([]byte(file)) || out["filename"] != name {
			t.Errorf("format %s as Base64: %d %v %v", format, r.StatusCode, err, out)
		}
	}
	if r, b := export(leaf, "15", "show-base64"); r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(b, "enter an export password") {
		t.Errorf("PKCS#12 as Base64 without password: %d %s", r.StatusCode, b)
	}
	for _, x := range []struct{ format, want string }{
		{"13", "format is binary"}, {"8", "format is binary"}, {"15", "format is binary"},
		{"7", "enter an export password"}, {"38", "Choose a format"}, {"40", "Choose a format"}} {
		r, b := export(leaf, x.format, "show-text")
		var out map[string]string
		if err := json.Unmarshal([]byte(b), &out); err != nil || r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(out["error"], x.want) {
			t.Errorf("show format %s: %d %v %v", x.format, r.StatusCode, err, out)
		}
	}
}

func TestTransferPages(t *testing.T) {
	ts, _ := newTestServer(t)
	approveAll(ts)
	c := client(t, ts)
	csrf := login(t, ts, c)
	post := func(path string, v url.Values) *http.Response {
		t.Helper()
		v.Set("csrf", csrf)
		r, err := c.PostForm(ts.URL+path, v)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	post("/", url.Values{"name": {"tx"}, "password": {"password1"}, "password2": {"password1"}})
	post("/db/tx/login", url.Values{"password": {"password1"}})
	ca := url.Values{"name": {"Root"}, "subj.0.key": {"O"}, "subj.0.val": {"Web"}, "subj.1.key": {"CN"}, "subj.1.val": {"Root"}, "keymode": {"new"}, "newkey": {"EC:P-256"}, "signer": {"self"},
		"hash": {"sha256"}, "notbefore": {"2026-01-01T00:00"}, "validn": {"10"}, "validunit": {"y"}, "ca": {"1"}, "subkey": {"1"}, "ku.5": {"1"}}
	r := post("/db/tx/new/cert", ca)
	loc := r.Header.Get("Location")
	if !strings.Contains(loc, "/item/") {
		t.Fatalf("create root: %d %s", r.StatusCode, loc)
	}
	root := strings.Split(strings.Split(loc, "/item/")[1], "?")[0]

	r, _ = c.Get(ts.URL + "/db/tx/export?id=" + root)
	if b := body(t, r); r.StatusCode != 200 || strings.Count(b, ">PEM (.crt)</option>") != 1 || strings.Count(b, ">PKCS #12 (.pfx)</option>") != 1 ||
		strings.Contains(b, "chain (.") || strings.Contains(b, "unusable") || strings.Contains(b, "OpenSSL config") ||
		strings.Contains(b, `type="radio"`) || !chainOffRE.MatchString(b) {
		t.Fatalf("export page: %d\n%s", r.StatusCode, b)
	}
	r = post("/db/tx/export", url.Values{"id": {root}, "format": {"1"}, "action": {"download"}})
	if cd := r.Header.Get("Content-Disposition"); !strings.Contains(cd, `filename=Root.crt`) || !strings.Contains(body(t, r), "BEGIN CERTIFICATE") {
		t.Fatalf("PEM download: %q", cd)
	}
	r = post("/db/tx/export", url.Values{"id": {root}, "format": {"1"}, "action": {"show-text"}})
	if b := body(t, r); !strings.Contains(b, `id="export-show" aria-labelledby="export-show-h" open data-autoopen`) || !strings.Contains(b, "BEGIN CERTIFICATE") {
		t.Fatal("show as text")
	}
	r = post("/db/tx/export", url.Values{"id": {root}, "format": {"15"}})
	if r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body(t, r), "enter an export password") {
		t.Fatalf("PKCS#12 without password: %d", r.StatusCode)
	}
	r = post("/db/tx/export", url.Values{"id": {root}, "format": {"15"}, "password": {"x"}, "password2": {"x"}})
	if ct := r.Header.Get("Content-Type"); ct != "application/x-pkcs12" {
		t.Fatalf("PKCS#12: %s %s", ct, body(t, r))
	}
	p12, _ := io.ReadAll(r.Body)
	r, _ = c.Get(ts.URL + "/db/tx/certs")
	if b := body(t, r); !strings.Contains(b, `form="selform"`) {
		t.Fatal("no selection checkboxes")
	}

	upload := func(files map[string][]byte, fields map[string]string) *http.Response {
		t.Helper()
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		for name, data := range files {
			fw, _ := mw.CreateFormFile("file", name)
			fw.Write(data)
		}
		mw.WriteField("back", "/db/tx/certs")
		for k, v := range fields {
			mw.WriteField(k, v)
		}
		mw.Close()
		req, _ := http.NewRequest("POST", ts.URL+"/db/tx/import", &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set("HX-Request", "true")
		req.Header.Set("X-CSRF-Token", csrf)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	// a foreign certificate as pasted text, and the root again as a file
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "Foreign"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, k.Public(), k)
	foreign := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	// The import overlay is in the database menu; nothing to check is an
	// error in it.
	if r := upload(nil, nil); r.Header.Get("HX-Redirect") != "/db/tx/certs?dialog=import&error=importitems.error.nofile" {
		t.Fatalf("empty upload: %s", r.Header.Get("HX-Redirect"))
	}
	r, _ = c.Get(ts.URL + "/db/tx/certs?dialog=import&error=importitems.error.nofile")
	if b := body(t, r); !strings.Contains(b, `id="dbdlg-import" aria-labelledby="dbdlg-import-h" open`) ||
		!strings.Contains(b, "Choose a file or paste PEM text.") || !strings.Contains(b, `data-dropzone`) {
		t.Fatalf("upload overlay:\n%s", b)
	}
	if r := upload(map[string][]byte{"root.p12": p12}, map[string]string{"pem": string(foreign)}); r.Header.Get("HX-Redirect") != "/db/tx/certs?dialog=import-review" {
		t.Fatalf("upload: %d %s", r.StatusCode, r.Header.Get("HX-Redirect"))
	}
	// The old page leads to the review.
	if r, _ := c.Get(ts.URL + "/db/tx/import"); r.Header.Get("Location") != "/db/tx/certs?dialog=import-review" {
		t.Fatalf("old import page: %s", r.Header.Get("Location"))
	}
	r, _ = c.Get(ts.URL + "/db/tx/certs?dialog=import-review")
	b := body(t, r)
	if !strings.Contains(b, `id="dbdlg-import-review"`) || !strings.Contains(b, "password required") || !strings.Contains(b, `value="Foreign"`) ||
		!strings.Contains(b, `class="import-item kind-cert"`) || !strings.Contains(b, "band-soon") {
		t.Fatalf("review:\n%s", b)
	}
	post("/db/tx/import/password", url.Values{"password": {"x"}, "back": {"/db/tx/certs"}})
	r, _ = c.Get(ts.URL + "/db/tx/certs?dialog=import-review")
	b = body(t, r)
	if !strings.Contains(b, "Already in the database as &#39;Root&#39;") || !strings.Contains(b, "import-item kind-key") {
		t.Fatalf("review after password:\n%s", b)
	}
	if r := post("/db/tx/import/commit", url.Values{"back": {"/db/tx/certs"}}); r.Header.Get("Location") != "/db/tx/certs?dialog=import-review&error=importitems.error.noselection" {
		t.Fatalf("commit without selection: %s", r.Header.Get("Location"))
	}
	r = post("/db/tx/import/commit", url.Values{"sel": {"0", "1", "2"}, "name.2": {"Foreign renamed"}})
	if loc := r.Header.Get("Location"); loc != "/db/tx/certs?notice=imported&n=1" {
		t.Fatalf("commit: %s", loc)
	}
	r, _ = c.Get(ts.URL + "/db/tx/certs")
	if b := body(t, r); !strings.Contains(b, "Foreign renamed") {
		t.Fatal("imported certificate not listed")
	}

	// Dump
	r = post("/db/tx/dump", url.Values{"password": {"a"}, "password2": {"b"}})
	if loc := r.Header.Get("Location"); !strings.Contains(loc, "dump.error.password") {
		t.Fatalf("dump with mismatched passwords: %q", loc)
	}
	r = post("/db/tx/dump", url.Values{"password": {"dump pass"}, "password2": {"dump pass"}})
	if ct := r.Header.Get("Content-Type"); ct != "application/zip" {
		t.Fatalf("dump: %s", ct)
	}

	// DH parameters: the empty board, two generations side by side, one
	// download, then Clear all
	r, _ = c.Get(ts.URL + "/dh")
	if b := body(t, r); !strings.Contains(b, "No Diffie-Hellman parameters created") || !strings.Contains(b, `data-open-dialog="dh-create"`) {
		t.Fatalf("dh page: %s", b)
	}
	r, _ = c.Get(ts.URL + "/dh?dialog=create")
	if b := body(t, r); !strings.Contains(b, `id="dh-create" aria-labelledby="dh-create-h" open data-autoopen`) {
		t.Fatal("no create overlay")
	}
	r = post("/dh", url.Values{"bits": {"99"}})
	if loc := r.Header.Get("Location"); loc != "/dh?dialog=create&error=dh.error.bits" {
		t.Fatalf("dh bad bits: %q", loc)
	}
	for _, id := range []string{"dhfirst1", "dhsecond2"} {
		r = post("/dh", url.Values{"bits": {"1024"}, "activity": {id}})
		if r.StatusCode != http.StatusSeeOther {
			t.Fatalf("dh start: %d", r.StatusCode)
		}
	}
	deadline := time.Now().Add(60 * time.Second)
	for {
		r, _ = c.Get(ts.URL + "/dh")
		b := body(t, r)
		if strings.Count(b, "/download\" download>") == 2 {
			if strings.Count(b, `class="inspect-group"`) != 2 || strings.Contains(b, "inspect-stack") {
				t.Fatalf("dh cards: %s", b)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("DH generation did not finish")
		}
		time.Sleep(100 * time.Millisecond)
	}
	r, _ = c.Get(ts.URL + "/dh/dhfirst1/download")
	if b := body(t, r); !strings.Contains(b, "BEGIN DH PARAMETERS") {
		t.Fatalf("dh download: %s", b)
	}
	post("/dh/clear", url.Values{})
	r, _ = c.Get(ts.URL + "/dh")
	if b := body(t, r); !strings.Contains(b, "No Diffie-Hellman parameters created") {
		t.Fatal("Clear all left cards")
	}
	if r, _ = c.Get(ts.URL + "/dh/dhfirst1/download"); r.StatusCode != http.StatusNotFound {
		t.Fatalf("download after Clear all: %d", r.StatusCode)
	}
}

func TestImportDuplicateInBatch(t *testing.T) {
	ts, _ := newTestServer(t)
	c := client(t, ts)
	csrf := login(t, ts, c)
	c.PostForm(ts.URL+"/", url.Values{"name": {"dup"}, "password": {"password1"}, "password2": {"password1"}, "csrf": {csrf}})
	c.PostForm(ts.URL+"/db/dup/login", url.Values{"password": {"password1"}, "csrf": {csrf}})
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "Twice"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, k.Public(), k)
	p := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	mw.WriteField("pem", string(p)+string(p))
	mw.Close()
	req, _ := http.NewRequest("POST", ts.URL+"/db/dup/import", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("X-CSRF-Token", csrf)
	c.Do(req)
	r, _ := c.Get(ts.URL + "/db/dup/certs?dialog=import-review")
	if b := body(t, r); r.StatusCode != 200 || !strings.Contains(b, "Found more than once") {
		t.Fatalf("review: %d\n%s", r.StatusCode, b)
	}
}
