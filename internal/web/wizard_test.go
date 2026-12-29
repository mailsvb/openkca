package web

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/mailsvb/openkca/internal/i18n"
)

type applied struct {
	user  string
	pw    string
	https bool
	rpID  string
}

func newTestWizard(t *testing.T, fail error) (*Wizard, *[]applied) {
	t.Helper()
	cat, err := i18n.Load()
	if err != nil {
		t.Fatal(err)
	}
	var calls []applied
	z, err := NewWizard(WizardConfig{Catalog: cat, Token: "tok3n", Apply: func(username string, pw []byte, https bool, rpID string) error {
		calls = append(calls, applied{username, string(pw), https, rpID})
		return fail
	}})
	if err != nil {
		t.Fatal(err)
	}
	return z, &calls
}

func wizardDo(z *Wizard, method, target string, form url.Values) (*http.Response, string) {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r := httptest.NewRequest(method, target, body)
	r.Host = "ca.example.org:9080"
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	w := httptest.NewRecorder()
	z.ServeHTTP(w, r)
	b, _ := io.ReadAll(w.Result().Body)
	return w.Result(), string(b)
}

func validForm(scheme string) url.Values {
	return url.Values{"token": {"tok3n"}, "username": {" sven "}, "password": {"correct horse"}, "password2": {"correct horse"},
		"scheme": {scheme}, "rp_id": {" CA.example.org "}}
}

func TestWizardToken(t *testing.T) {
	z, calls := newTestWizard(t, nil)
	// the form asks for the token; the server never puts it into a page
	for _, target := range []string{"/", "/setup"} {
		res, body := wizardDo(z, "GET", target, nil)
		if res.StatusCode != http.StatusOK || !strings.Contains(body, `name="token" value=""`) ||
			!strings.Contains(body, `name="username" value="admin"`) || !strings.Contains(body, `name="password2"`) || strings.Contains(body, "tok3n") {
			t.Errorf("GET %s: %d", target, res.StatusCode)
		}
		if res.Header.Get("Strict-Transport-Security") != "" || res.Header.Get("Content-Security-Policy") == "" {
			t.Error("wrong security headers")
		}
	}
	if _, body := wizardDo(z, "GET", "/setup?token=pasted", nil); !strings.Contains(body, `name="token" value="pasted"`) {
		t.Error("?token= does not fill the field")
	}
	for _, token := range []string{"", "wrong", "tok3"} {
		form := validForm("https")
		form.Set("token", token)
		res, body := wizardDo(z, "POST", "/setup", form)
		if res.StatusCode != http.StatusForbidden || !strings.Contains(body, `class="error"`) ||
			!strings.Contains(body, `name="token" value=""`) {
			t.Errorf("POST with token %q: %d", token, res.StatusCode)
		}
	}
	if len(*calls) != 0 {
		t.Errorf("Apply called %d times", len(*calls))
	}
	// a pasted token with a line break works
	form := validForm("https")
	form.Set("token", " tok3n\n")
	if res, _ := wizardDo(z, "POST", "/setup", form); res.StatusCode != http.StatusOK || len(*calls) != 1 {
		t.Errorf("POST with a padded token: %d, %d calls", res.StatusCode, len(*calls))
	}
}

func TestWizardValidation(t *testing.T) {
	z, calls := newTestWizard(t, nil)
	for name, change := range map[string]func(url.Values){
		"short":    func(f url.Values) { f.Set("password", "short"); f.Set("password2", "short") },
		"username": func(f url.Values) { f.Set("username", "") },
		"spaces":   func(f url.Values) { f.Set("username", "a b") },
		"mismatch": func(f url.Values) { f.Set("password2", "other horse") },
		"scheme":   func(f url.Values) { f.Set("scheme", "ftp") },
		"ip":       func(f url.Values) { f.Set("rp_id", "192.0.2.1") },
		"url":      func(f url.Values) { f.Set("rp_id", "https://ca.example.org") },
		"port":     func(f url.Values) { f.Set("rp_id", "ca.example.org:9080") },
	} {
		f := validForm("http")
		change(f)
		res, body := wizardDo(z, "POST", "/setup", f)
		if res.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, `class="error"`) {
			t.Errorf("%s: %d", name, res.StatusCode)
		}
		if strings.Contains(body, "correct horse") {
			t.Errorf("%s: the password is in the page", name)
		}
	}
	if len(*calls) != 0 {
		t.Errorf("Apply called %d times", len(*calls))
	}
}

func TestWizardApply(t *testing.T) {
	for _, scheme := range []string{"https", "http"} {
		z, calls := newTestWizard(t, nil)
		res, body := wizardDo(z, "POST", "/setup", validForm(scheme))
		want := scheme + "://ca.example.org:9080/"
		if res.StatusCode != http.StatusOK || !strings.Contains(body, `http-equiv="refresh" content="5;url=`+want+`"`) ||
			!strings.Contains(body, `href="`+want+`"`) {
			t.Errorf("%s: %d\n%s", scheme, res.StatusCode, body)
		}
		if len(*calls) != 1 || (*calls)[0] != (applied{"sven", "correct horse", scheme == "https", "ca.example.org"}) {
			t.Errorf("%s: calls %+v", scheme, *calls)
		}
		select {
		case <-z.Done():
		default:
			t.Errorf("%s: Done not closed", scheme)
		}
		// later requests see the last page and change nothing
		if _, body := wizardDo(z, "POST", "/setup", validForm("http")); !strings.Contains(body, want) || len(*calls) != 1 {
			t.Errorf("%s: second POST applied again", scheme)
		}
		if _, body := wizardDo(z, "GET", "/setup", nil); !strings.Contains(body, want) {
			t.Errorf("%s: GET after apply", scheme)
		}
	}
}

func TestWizardApplyFails(t *testing.T) {
	z, _ := newTestWizard(t, errors.New("disk full"))
	res, body := wizardDo(z, "POST", "/setup", validForm("https"))
	if res.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, `class="error"`) {
		t.Errorf("%d", res.StatusCode)
	}
	select {
	case <-z.Done():
		t.Error("Done closed after a failure")
	default:
	}
}
