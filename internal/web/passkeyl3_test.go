package web

import (
	"bytes"
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/auth"
)

// signalRE finds a page's list of accepted credentials for the Signal API.
var signalRE = regexp.MustCompile(`data-passkey-signal="([^"]*)"`)

// pageSignal decodes the Signal API data of a page, nil if it has none.
func pageSignal(t *testing.T, page string) map[string]any {
	t.Helper()
	m := signalRE.FindStringSubmatch(page)
	if m == nil {
		return nil
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(html.UnescapeString(m[1])), &out); err != nil {
		t.Fatalf("signal %q: %v", m[1], err)
	}
	return out
}

// acceptedIDs are the credential IDs of a signalAllAcceptedCredentials
// message, sorted.
func acceptedIDs(t *testing.T, sig any) []string {
	t.Helper()
	m, ok := sig.(map[string]any)
	if !ok {
		t.Fatalf("no signal: %v", sig)
	}
	if m["rpId"] != testRPID || m["userId"] == "" {
		t.Fatalf("signal: %v", m)
	}
	var ids []string
	for _, id := range m["allAcceptedCredentialIds"].([]any) {
		ids = append(ids, id.(string))
	}
	slices.Sort(ids)
	return ids
}

func sortedIDs(keys ...*softKey) []string {
	var ids []string
	for _, k := range keys {
		ids = append(ids, b64u(k.id))
	}
	slices.Sort(ids)
	return ids
}

// upgrade runs an automatic upgrade with k in a browser signed in with the
// password.
func upgrade(t *testing.T, ts string, c *http.Client, csrf string, k *softKey) (int, map[string]any) {
	t.Helper()
	st, out, raw := postJSON(t, c, ts+"/passkeys/upgrade/begin", csrf, "", nil)
	if st != http.StatusOK {
		return st, out
	}
	var opts struct {
		Mediation string `json:"mediation"`
		PublicKey struct {
			AuthenticatorSelection struct {
				UserVerification string `json:"userVerification"`
			} `json:"authenticatorSelection"`
		} `json:"publicKey"`
	}
	json.Unmarshal(raw, &opts)
	if opts.Mediation != "conditional" || opts.PublicKey.AuthenticatorSelection.UserVerification != "preferred" {
		t.Fatalf("upgrade options: %s", raw)
	}
	st, out, _ = postJSON(t, c, ts+"/passkeys/upgrade/finish", csrf, "application/json", k.create(t, raw))
	return st, out
}

func homePage(t *testing.T, ts string, c *http.Client) string {
	t.Helper()
	r, err := c.Get(ts + "/")
	if err != nil {
		t.Fatal(err)
	}
	return body(t, r)
}

func TestPasskeyUpgrade(t *testing.T) {
	ts, srv := newWebAuthnServer(t)
	c := browser(ts)
	csrf := login(t, ts, c)
	if !strings.Contains(homePage(t, ts.URL, c), "data-passkey-upgrade") {
		t.Fatal("no upgrade offered after a login with the password")
	}
	// Without the CSRF token nothing happens, and the offer stands.
	if st, _, _ := postJSON(t, c, ts.URL+"/passkeys/upgrade/begin", "", "", nil); st != http.StatusForbidden {
		t.Fatalf("upgrade without CSRF token: %d", st)
	}

	// The password manager creates the passkey without user presence or
	// verification.
	pm := newSoftKey(true, false)
	pm.quiet = true
	if st, out := upgrade(t, ts.URL, c, csrf, pm); st != http.StatusOK || out["added"] != true {
		t.Fatalf("upgrade: %d %v", st, out)
	}
	date := time.Now().Format(time.DateOnly)
	if k, ok := srv.passkeys.ByCredential(pm.id); !ok || k.Label != "Added at sign-in "+date {
		t.Fatalf("upgraded passkey: %v %+v", ok, k)
	}
	// Once per login.
	if st, _ := upgrade(t, ts.URL, c, csrf, newSoftKey(true, false)); st != http.StatusForbidden {
		t.Fatalf("second upgrade: %d", st)
	}
	if strings.Contains(homePage(t, ts.URL, c), "data-passkey-upgrade") {
		t.Fatal("upgrade still offered after it was used")
	}

	// The new passkey signs in (with user verification).
	b := browser(ts)
	if st, out := passkeySignIn(t, ts.URL, b, pm); st != http.StatusOK || out["redirect"] != "/" {
		t.Fatalf("sign-in with the upgraded passkey: %d %v", st, out)
	}
	// A session opened with a passkey gets no offer.
	page := homePage(t, ts.URL, b)
	if strings.Contains(page, "data-passkey-upgrade") {
		t.Fatal("upgrade offered after a passkey login")
	}
	m := regexp.MustCompile(`"X-CSRF-Token":"([^"]+)"`).FindStringSubmatch(page)
	if m == nil {
		t.Fatal("no CSRF token")
	}
	if st, _ := upgrade(t, ts.URL, b, m[1], newSoftKey(true, false)); st != http.StatusForbidden {
		t.Fatalf("upgrade in a passkey session: %d", st)
	}

	// A second upgrade the same day gets a number.
	c2 := browser(ts)
	if st, _ := upgrade(t, ts.URL, c2, login(t, ts, c2), newSoftKey(true, false)); st != http.StatusOK {
		t.Fatalf("second login's upgrade: %d", st)
	}
	if !srv.passkeys.HasLabel(auth.AdministratorID, "Added at sign-in "+date+" (2)") {
		t.Fatalf("numbered label missing: %+v", srv.passkeys.List(auth.AdministratorID))
	}

	// The offer lapses.
	upgradeWindow = 0
	t.Cleanup(func() { upgradeWindow = 2 * time.Minute })
	c3 := browser(ts)
	csrf3 := login(t, ts, c3)
	if strings.Contains(homePage(t, ts.URL, c3), "data-passkey-upgrade") {
		t.Fatal("lapsed upgrade still offered")
	}
	if st, _ := upgrade(t, ts.URL, c3, csrf3, newSoftKey(true, false)); st != http.StatusForbidden {
		t.Fatalf("lapsed upgrade: %d", st)
	}
	if n := srv.passkeys.Total(); n != 2 {
		t.Fatalf("%d passkeys", n)
	}
}

func TestPasskeyAutofillAndSignals(t *testing.T) {
	ts, srv := newWebAuthnServer(t)
	c := browser(ts)
	csrf := login(t, ts, c)
	mac, phone := newSoftKey(true, false), newSoftKey(true, false)
	for label, k := range map[string]*softKey{"Mac": mac, "Phone": phone} {
		if st, out := addServerPasskey(t, ts.URL, c, csrf, k, label, serverPassword); st != http.StatusOK {
			t.Fatalf("add %s: %d %v", label, st, out)
		}
	}
	r, _ := browser(ts).Get(ts.URL + "/login")
	if !strings.Contains(body(t, r), `autocomplete="current-password webauthn"`) {
		t.Fatal("the password field does not offer passkeys")
	}

	// The autofill request: conditional mediation, a ceremony that may wait
	// longer than a dialog.
	b := browser(ts)
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/login/passkey/begin?mediation=conditional", nil)
	resp, err := b.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(body(t, resp))
	if resp.StatusCode != http.StatusOK || !bytes.Contains(raw, []byte(`"mediation":"conditional"`)) {
		t.Fatalf("conditional begin: %d %s", resp.StatusCode, raw)
	}
	if ck := resp.Header.Get("Set-Cookie"); !strings.Contains(ck, "Max-Age=600") {
		t.Fatalf("pre-login cookie: %s", ck)
	}
	st, out, _ := postJSON(t, b, ts.URL+"/login/passkey/finish", "", "application/json", mac.get(t, raw))
	if st != http.StatusOK || out["redirect"] != "/" {
		t.Fatalf("autofill sign-in: %d %v", st, out)
	}
	// The login tells the password manager every passkey still registered.
	if ids := acceptedIDs(t, out["signal"]); !slices.Equal(ids, sortedIDs(mac, phone)) {
		t.Fatalf("signal after sign-in: %v", ids)
	}
	r, _ = c.Get(ts.URL + "/profile")
	if ids := acceptedIDs(t, pageSignal(t, body(t, r))); !slices.Equal(ids, sortedIDs(mac, phone)) {
		t.Fatalf("signal on the passkeys page: %v", ids)
	}

	// Remove the Mac: the page lists only the phone, and signing in with the
	// Mac tells the browser to forget it.
	var macID string
	for _, k := range srv.passkeys.List(auth.AdministratorID) {
		if k.Label == "Mac" {
			macID = k.ID
		}
	}
	resp, err = c.PostForm(ts.URL+"/passkeys/"+macID+"/delete", url.Values{"csrf": {csrf}, "password": {serverPassword}})
	if err != nil {
		t.Fatal(err)
	}
	body(t, resp)
	r, _ = c.Get(ts.URL + "/profile")
	if ids := acceptedIDs(t, pageSignal(t, body(t, r))); !slices.Equal(ids, sortedIDs(phone)) {
		t.Fatalf("signal after removal: %v", ids)
	}
	st, out = passkeySignIn(t, ts.URL, browser(ts), mac)
	unknown, _ := out["unknown"].(map[string]any)
	if st != http.StatusUnauthorized || unknown["credentialId"] != b64u(mac.id) || unknown["rpId"] != testRPID {
		t.Fatalf("removed passkey: %d %v", st, out)
	}
	// A passkey of another user handle (a database's) is never reported.
	stranger := newSoftKey(true, false)
	stranger.userHandle = bytes.Repeat([]byte{7}, 16)
	if st, out := passkeySignIn(t, ts.URL, browser(ts), stranger); st != http.StatusUnauthorized || out["unknown"] != nil {
		t.Fatalf("stranger: %d %v", st, out)
	}
}

func TestMLDSAServerPasskey(t *testing.T) {
	ts, srv := newWebAuthnServer(t)
	c := browser(ts)
	csrf := login(t, ts, c)
	_, _, raw := postJSON(t, c, ts.URL+"/passkeys/register/begin", csrf, "application/x-www-form-urlencoded",
		[]byte(url.Values{"label": {"PQ"}, "password": {serverPassword}}.Encode()))
	var opts struct {
		PublicKey struct {
			Params []struct {
				Alg int `json:"alg"`
			} `json:"pubKeyCredParams"`
			Hints []string `json:"hints"`
		} `json:"publicKey"`
	}
	json.Unmarshal(raw, &opts)
	if len(opts.PublicKey.Params) == 0 || opts.PublicKey.Params[0].Alg != -48 {
		t.Fatalf("ML-DSA-44 is not preferred: %s", raw)
	}
	if !slices.Equal(opts.PublicKey.Hints, []string{"client-device", "hybrid"}) {
		t.Fatalf("hints: %v", opts.PublicKey.Hints)
	}
	pq := newMLDSAKey(t, false)
	if st, out, _ := postJSON(t, c, ts.URL+"/passkeys/register/finish", csrf, "application/json", pq.create(t, raw)); st != http.StatusOK {
		t.Fatalf("register: %d %v", st, out)
	}
	if k, _ := srv.passkeys.ByCredential(pq.id); len(k.PublicKey) < 1312 {
		t.Fatalf("public key of %d bytes", len(k.PublicKey))
	}
	if st, out := passkeySignIn(t, ts.URL, browser(ts), pq); st != http.StatusOK {
		t.Fatalf("sign-in: %d %v", st, out)
	}
}
