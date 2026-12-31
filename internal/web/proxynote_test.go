package web

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/mailsvb/openkca/internal/acme"
	"github.com/mailsvb/openkca/internal/db"
)

// forward passes requests on as a TLS proxy does.
type forward struct{ proto string }

func (f forward) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("X-Forwarded-For", "198.51.100.7")
	r.Header.Set("X-Forwarded-Proto", f.proto)
	return http.DefaultTransport.RoundTrip(r)
}

// TestProxyNote: when connectors refuse what a proxy passes on, the log
// names the proxy once and the connector's page says what to change.
func TestProxyNote(t *testing.T) {
	for _, tc := range []struct {
		name, typ, trusted, proto string
		log, note                 string // "" for none
	}{
		{"not listed", db.ConnectorACME, "10.0.0.0/8", "https", "not in general.trusted_proxies", "your proxy 127.0.0.1 is not in general.trusted_proxies"},
		{"listed, but says http", db.ConnectorEST, "127.0.0.1", "http", "did not pass on X-Forwarded-Proto", "the proxy 127.0.0.1 does not tell OpenKCA"},
		{"right", db.ConnectorACME, "127.0.0.1", "https", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var log bytes.Buffer
			fx := newESTFixture(t, func(c *Config) {
				p := netip.MustParsePrefix(strings.Replace(tc.trusted+"/32", "/8/32", "/8", 1))
				c.TrustedProxies = []netip.Prefix{p}
				c.Logger = slog.New(slog.NewTextHandler(&log, nil))
			})
			plain := httptest.NewServer(fx.srv)
			defer plain.Close()
			c := client(t, plain)
			c.Transport = forward{tc.proto}
			csrf := login(t, plain, c)
			if _, err := c.PostForm(plain.URL+"/db/dev/login", url.Values{"password": {"password1"}, "csrf": {csrf}}); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(log.String(), "connector request refused") {
				t.Error("a warning without a connector request")
			}

			for range 3 {
				for _, p := range []string{"/acme/web/directory", "/.well-known/est/" + fx.label + "/cacerts"} {
					r, err := c.Get(plain.URL + p)
					if err != nil {
						t.Fatal(err)
					}
					io.Copy(io.Discard, r.Body)
					r.Body.Close()
					if (r.StatusCode == http.StatusForbidden) != (tc.log != "") {
						t.Errorf("GET %s: %d", p, r.StatusCode)
					}
				}
			}
			want := 0
			if tc.log != "" {
				want = 1
			}
			if n := strings.Count(log.String(), "connector request refused"); n != want || !strings.Contains(log.String(), tc.log) {
				t.Errorf("%d warnings, want %d with %q:\n%s", n, want, tc.log, log.String())
			}

			cfg, err := acme.Default().Marshal()
			if err != nil {
				t.Fatal(err)
			}
			conn := &db.Connector{Type: tc.typ, Name: "c", Label: "web", CAID: fx.caID, Enabled: true, Config: string(cfg)}
			if tc.typ == db.ConnectorEST {
				conn.Config = "{}"
			} else {
				conn.Profiles = []db.ACMEProfile{{Name: "default", Default: true, CAID: fx.caID, Validity: acme.Default().Profile.Validity}}
			}
			if err := fx.bg.Get("dev").Handle.SaveConnector(t.Context(), conn, "connector.create"); err != nil {
				t.Fatal(err)
			}
			r, err := c.Get(plain.URL + "/db/dev/connectors/" + strconv.FormatInt(conn.ID, 10))
			if err != nil {
				t.Fatal(err)
			}
			b := body(t, r)
			if r.StatusCode != http.StatusOK || strings.Contains(b, "are refused") != (tc.note != "") || !strings.Contains(b, tc.note) {
				t.Errorf("connector page: %d, want the note %q", r.StatusCode, tc.note)
			}
		})
	}
}

// Anyone can send forwarding headers, so the warnings are limited, and a
// request without them says nothing about a proxy.
func TestProxyWarningsLimited(t *testing.T) {
	var log bytes.Buffer
	_, srv := newTestServer(t, func(c *Config) { c.Logger = slog.New(slog.NewTextHandler(&log, nil)) })
	for i := range 200 {
		r := httptest.NewRequest(http.MethodGet, "http://ca.example.org/acme/web/directory", nil)
		r.RemoteAddr = "192.0.2." + strconv.Itoa(i) + ":5000"
		if i >= 100 {
			r.Header.Set("X-Forwarded-Proto", "https")
		}
		srv.ServeHTTP(httptest.NewRecorder(), r)
		if n := strings.Count(log.String(), "connector request refused"); i < 100 && n != 0 {
			t.Fatal("a warning without a proxy")
		}
	}
	if n := strings.Count(log.String(), "connector request refused"); n != maxProxyWarnings {
		t.Errorf("%d warnings, want %d", n, maxProxyWarnings)
	}
}
