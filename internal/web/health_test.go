package web

import (
	"net/http"
	"testing"
)

func TestHealthz(t *testing.T) {
	ts, _ := newTestServer(t)
	res, err := client(t, ts).Get(ts.URL + HealthPath) // not logged in
	if err != nil {
		t.Fatal(err)
	}
	if b := body(t, res); res.StatusCode != http.StatusOK || b != "ok\n" {
		t.Errorf("server: %d %q", res.StatusCode, b)
	}
	if res.Header.Get("Cache-Control") != "no-store" || len(res.Cookies()) != 0 {
		t.Errorf("server: headers %v", res.Header)
	}

	z, _ := newTestWizard(t, nil)
	if res, b := wizardDo(z, "GET", HealthPath, nil); res.StatusCode != http.StatusOK || b != "ok\n" {
		t.Errorf("wizard: %d %q", res.StatusCode, b)
	}
}
