package web

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/pkcs12"
)

type inspectFixture struct {
	certPEM, keyPEM, caPEM []byte
	certDER, keyDER        []byte
	caDER                  []byte
}

func newInspectFixture(t *testing.T) inspectFixture {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Inspect CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "leaf.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"leaf.example"}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	return inspectFixture{
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		keyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		caPEM:   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		certDER: der, keyDER: keyDER, caDER: caDER,
	}
}

// inspectUpload sends files (name → content) as htmx does.
func inspectUpload(t *testing.T, c *http.Client, ts *httptest.Server, base, csrf, password string, files map[string][]byte) string {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for name, data := range files {
		w, _ := mw.CreateFormFile("file", name)
		w.Write(data)
	}
	if password != "" {
		mw.WriteField("password", password)
	}
	mw.Close()
	req, _ := http.NewRequest("POST", ts.URL+base+"inspect", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("X-CSRF-Token", csrf)
	req.Header.Set("HX-Request", "true")
	r, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b := body(t, r)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("upload: %d\n%s", r.StatusCode, b)
	}
	return b
}

func htmxGet(t *testing.T, c *http.Client, u string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", u, nil)
	req.Header.Set("HX-Request", "true")
	r, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return r.StatusCode, body(t, r)
}

var cardRE = regexp.MustCompile(`data-card="([0-9a-f]+)"`)

func TestInspector(t *testing.T) {
	ts, _ := newTestServer(t)
	c := client(t, ts)
	csrf := login(t, ts, c)
	fx := newInspectFixture(t)

	r, _ := c.Get(ts.URL + "/inspect")
	if b := body(t, r); r.StatusCode != 200 || !strings.Contains(b, `hx-post="/inspect"`) || !strings.Contains(b, `href="/inspect" aria-current="page"`) {
		t.Fatalf("page: %d", r.StatusCode)
	}
	// the upload is an overlay behind the Import button, open with ?dialog=import
	r, _ = c.Get(ts.URL + "/inspect?dialog=import")
	if b := body(t, r); !strings.Contains(b, `data-open-dialog="inspect-import"`) || !strings.Contains(b, `id="inspect-import" aria-labelledby="inspect-import-h" open data-autoopen`) {
		t.Error("no import overlay")
	}
	// a certificate, its key and an unsupported file: one stack, one rejection
	b := inspectUpload(t, c, ts, "/", csrf, "", map[string][]byte{
		"leaf.pem": fx.certPEM, "leaf.key": fx.keyPEM, "notes.txt": []byte("hello world"),
	})
	if !strings.Contains(b, `class="inspect-stack"`) || strings.Count(b, "data-card=") != 2 {
		t.Fatalf("no stack of two:\n%s", b)
	}
	if !strings.Contains(b, `hx-swap-oob="beforeend:section[data-toasts]"`) || !strings.Contains(b, "notes.txt is not supported") {
		t.Fatalf("no rejection popup:\n%s", b)
	}
	// the CA, added later, joins the stack: the leaf on top, the CA last
	b = inspectUpload(t, c, ts, "/", csrf, "", map[string][]byte{"ca.der": fx.caDER})
	if strings.Count(b, `class="inspect-stack"`) != 1 || strings.Count(b, "data-card=") != 3 {
		t.Fatalf("the CA did not join:\n%s", b)
	}
	leaf, caAt := strings.Index(b, "leaf.example</strong>"), strings.Index(b, "Inspect CA</strong>")
	if leaf < 0 || caAt < 0 || leaf > caAt {
		t.Errorf("order: leaf at %d, CA at %d", leaf, caAt)
	}
	if !strings.Contains(b, "Issued by</span> <strong title=\"Inspect CA\">Inspect CA") {
		t.Error("no issuer relation")
	}
	// the self-signed CA names itself; the subject is a tile, the state only a colour
	if !strings.Contains(b, `Issued by</span> <strong title="Inspect CA">Inspect CA</strong> <span class="ic-rel-note">(Self-signed)</span>`) {
		t.Error("the CA is not marked self-signed")
	}
	if !strings.Contains(b, "<dt>Common name</dt>") || strings.Contains(b, "ii-dn") || strings.Contains(b, "band-state") || strings.Contains(b, "ii-chips") {
		t.Errorf("card content:\n%s", b)
	}
	ids := cardRE.FindAllStringSubmatch(b, -1)
	// the leaf's details: one list with the subject and the extensions, the
	// relations as links in the head
	if _, d := htmxGet(t, c, ts.URL+"/inspect/"+ids[0][1]+"/details"); !strings.Contains(d, "<dt>Subject</dt>") ||
		!strings.Contains(d, `class="ext-dt"`) || !strings.Contains(d, `<a class="rel-pill"`) || strings.Count(d, "<dl") != 1 {
		t.Errorf("leaf details:\n%s", d)
	}
	// details and ASN.1 of each card
	for _, m := range ids {
		code, d := htmxGet(t, c, ts.URL+"/inspect/"+m[1]+"/details")
		if code != 200 || !strings.Contains(d, `id="inspect-dlg-h"`) || !strings.Contains(d, `class="dlg-file mono"`) || strings.Contains(d, "<h2>") {
			t.Fatalf("details %s: %d\n%s", m[1], code, d)
		}
		code, a := htmxGet(t, c, ts.URL+"/inspect/"+m[1]+"/asn1")
		if code != 200 || !strings.Contains(a, "data-asn1-tree") {
			t.Fatalf("asn1 %s: %d\n%s", m[1], code, a)
		}
		if strings.Contains(a, "Private key") || strings.Contains(d, "Private key") {
			if !strings.Contains(a, "asn1-secret") || !strings.Contains(a, "data-asn1-reveal") {
				t.Errorf("the private key is not masked:\n%s", a)
			}
		}
	}
	// without htmx the page opens with the overlay
	r, _ = c.Get(ts.URL + "/inspect/" + ids[0][1] + "/asn1?view=file")
	if b := body(t, r); !strings.Contains(b, `id="inspect-dlg" aria-labelledby="inspect-dlg-h" open data-autoopen`) {
		t.Error("no overlay without htmx")
	}
	// remove one, then clear
	req, _ := http.NewRequest("POST", ts.URL+"/inspect/"+ids[0][1]+"/remove", strings.NewReader(url.Values{"csrf": {csrf}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("HX-Request", "true")
	r, _ = c.Do(req)
	if b := body(t, r); strings.Count(b, "data-card=") != 2 {
		t.Errorf("remove: %d cards", strings.Count(b, "data-card="))
	}
	r, _ = c.PostForm(ts.URL+"/inspect/clear", url.Values{"csrf": {csrf}})
	if r.StatusCode != http.StatusSeeOther {
		t.Fatalf("clear: %d", r.StatusCode)
	}
	r, _ = c.Get(ts.URL + "/inspect")
	if b := body(t, r); strings.Contains(b, "data-card=") {
		t.Error("clear left cards")
	}
	if code, _ := htmxGet(t, c, ts.URL+"/inspect/"+ids[1][1]+"/details"); code != http.StatusNotFound {
		t.Errorf("details after clear: %d", code)
	}
}

func TestInspectorPKCS12AndLogout(t *testing.T) {
	ts, _ := newTestServer(t)
	c := client(t, ts)
	csrf := login(t, ts, c)
	fx := newInspectFixture(t)
	p12, err := pkcs12.Encode(pkcs12.Bag{DER: fx.keyDER, FriendlyName: "bundle"},
		[]pkcs12.Bag{{DER: fx.certDER}, {DER: fx.caDER}}, "secret", pkcs12.AES256)
	if err != nil {
		t.Fatal(err)
	}
	b := inspectUpload(t, c, ts, "/", csrf, "", map[string][]byte{"bundle.p12": p12})
	if !strings.Contains(b, "kind-locked") || strings.Contains(b, "data-card=") {
		t.Fatalf("not locked:\n%s", b)
	}
	m := regexp.MustCompile(`action="/inspect/([0-9a-f]+)/password"`).FindStringSubmatch(b)
	if m == nil {
		t.Fatal("no password form")
	}
	post := func(pw string) string {
		req, _ := http.NewRequest("POST", ts.URL+"/inspect/"+m[1]+"/password", strings.NewReader(url.Values{"csrf": {csrf}, "password": {pw}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("HX-Request", "true")
		r, _ := c.Do(req)
		return body(t, r)
	}
	if b := post("wrong"); !strings.Contains(b, "kind-locked") || !strings.Contains(b, "the password is wrong") {
		t.Fatalf("wrong password:\n%s", b)
	}
	b = post("secret")
	if strings.Contains(b, "kind-locked") || strings.Count(b, "data-card=") != 3 || strings.Count(b, `class="inspect-stack"`) != 1 {
		t.Fatalf("unlocked:\n%s", b)
	}
	if !strings.Contains(b, "from PKCS#12") {
		t.Error("no container chip")
	}
	id := cardRE.FindStringSubmatch(b)[1]
	_, a := htmxGet(t, c, ts.URL+"/inspect/"+id+"/asn1?view=container")
	if !strings.Contains(a, "pkcs8ShroudedKeyBag") {
		t.Errorf("container view:\n%s", a)
	}
	// signing out wipes the board
	c.PostForm(ts.URL+"/logout", url.Values{"csrf": {csrf}})
	csrf = login(t, ts, c)
	r, _ := c.Get(ts.URL + "/inspect")
	if b := body(t, r); strings.Contains(b, "data-card=") {
		t.Error("the board survived the logout")
	}
}

func TestInspectorInsideDatabase(t *testing.T) {
	ts, _ := newTestServer(t)
	c := client(t, ts)
	csrf := login(t, ts, c)
	c.PostForm(ts.URL+"/", url.Values{"name": {"insp"}, "password": {"password1"}, "password2": {"password1"}, "csrf": {csrf}})
	c.PostForm(ts.URL+"/db/insp/login", url.Values{"password": {"password1"}, "csrf": {csrf}})
	fx := newInspectFixture(t)
	r, _ := c.Get(ts.URL + "/db/insp/inspect")
	if b := body(t, r); r.StatusCode != 200 || !strings.Contains(b, `action="/db/insp/logout"`) || !strings.Contains(b, `href="/db/insp/inspect"`) {
		t.Fatalf("inside the database: %d", r.StatusCode)
	}
	b := inspectUpload(t, c, ts, "/db/insp/", csrf, "", map[string][]byte{"leaf.pem": fx.certPEM, "leaf.key": fx.keyPEM})
	if !strings.Contains(b, `hx-post="/db/insp/inspect/import"`) {
		t.Fatalf("no import button:\n%s", b)
	}
	vals := url.Values{"csrf": {csrf}}
	for _, m := range cardRE.FindAllStringSubmatch(b, -1) {
		vals.Add("item", m[1])
	}
	r, _ = c.PostForm(ts.URL+"/db/insp/inspect/import", vals)
	if loc := r.Header.Get("Location"); r.StatusCode != http.StatusSeeOther || loc != "/db/insp/inspect?dialog=import-review" {
		t.Fatalf("import: %d %s", r.StatusCode, loc)
	}
	r, _ = c.Get(ts.URL + "/db/insp/inspect?dialog=import-review")
	if b := body(t, r); !strings.Contains(b, "data-import-review") || strings.Count(b, `class="import-item kind-`) != 2 {
		t.Fatalf("review:\n%s", b)
	}
}
