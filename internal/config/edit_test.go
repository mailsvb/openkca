package config

import (
	"os"
	"strings"
	"testing"
)

func TestSetValues(t *testing.T) {
	for _, tc := range []struct {
		name, in, want string
		edits          []Edit
	}{
		{"double quoted", "general:\n  listen: \":8443\"\n", "general:\n  listen: \":9443\"\n",
			[]Edit{{"general", "listen", ":9443"}}},
		{"single quoted with comment", "general:\n  listen: ':8443'   # https\n", "general:\n  listen: \":9443\"   # https\n",
			[]Edit{{"general", "listen", ":9443"}}},
		{"plain with comment", "crl:\n  listen: 127.0.0.1:8080 # off: \"\"\n", "crl:\n  listen: \"127.0.0.1:9080\" # off: \"\"\n",
			[]Edit{{"crl", "listen", "127.0.0.1:9080"}}},
		{"escaped quote", "general:\n  password_hash: \"a\\\"b\"  # x\n", "general:\n  password_hash: \"$argon2id$v=19$a/b\"  # x\n",
			[]Edit{{"general", "password_hash", "$argon2id$v=19$a/b"}}},
		{"empty value", "general:\n  listen:\n  data_dir: d\n", "general:\n  listen: \":1\"\n  data_dir: d\n",
			[]Edit{{"general", "listen", ":1"}}},
		{"empty value with comment", "general:\n  listen: # later\n", "general:\n  listen: \":1\" # later\n",
			[]Edit{{"general", "listen", ":1"}}},
		{"missing key", "general:\n    data_dir: d # x\ncrl:\n  listen: \"\"\n", "general:\n    listen: \":1\"\n    data_dir: d # x\ncrl:\n  listen: \"\"\n",
			[]Edit{{"general", "listen", ":1"}}},
		{"empty section", "general:\n  data_dir: d\ncrl:\ndatabases: []\n", "general:\n  data_dir: d\ncrl:\n  listen: \":2\"\ndatabases: []\n",
			[]Edit{{"crl", "listen", ":2"}}},
		{"missing section", "general:\n  data_dir: d", "general:\n  data_dir: d\ncrl:\n  base_urls: \"x\"\n  listen: \":2\"\n",
			[]Edit{{"crl", "listen", ":2"}, {"crl", "base_urls", "x"}}},
		{"bool", "general:\n  https: true # off: proxy\n", "general:\n  https: false # off: proxy\n",
			[]Edit{{"general", "https", false}}},
		{"missing bool", "general:\n  data_dir: d\n", "general:\n  https: false\n  data_dir: d\n",
			[]Edit{{"general", "https", false}}},
		{"other type", "general:\n  listen: \":1\"\n", "",
			[]Edit{{"general", "listen", 1}}},
		{"flow section", "# “quoted” …\ngeneral: {}\n", "",
			[]Edit{{"general", "listen", ":1"}}},
	} {
		got, err := SetValues([]byte(tc.in), tc.edits)
		if tc.want == "" {
			if err == nil {
				t.Errorf("%s: no error, got %q", tc.name, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
		} else if string(got) != tc.want {
			t.Errorf("%s:\n got %q\nwant %q", tc.name, got, tc.want)
		}
	}
}

// The shipped configurations keep everything but the edited lines.
func TestSetValuesShipped(t *testing.T) {
	for _, file := range []string{"../../config.example.yaml"} {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		out, err := SetValues(b, []Edit{
			{"general", "listen", "127.0.0.1:443"},
			{"crl", "listen", ""},
			{"general", "https", true},
		})
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		before, after := strings.Split(string(b), "\n"), strings.Split(string(out), "\n")
		if len(before) != len(after) {
			t.Fatalf("%s: %d lines, was %d", file, len(after), len(before))
		}
		changed := 0
		for i := range before {
			if before[i] != after[i] {
				changed++
			}
		}
		if changed != 3 {
			t.Errorf("%s: %d lines changed, want 3:\n%s", file, changed, out)
		}
		c, err := Parse(out, t.TempDir())
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		if c.General.Listen != "127.0.0.1:443" || !c.General.TLS() || c.CRL.ListenAddr() != "" {
			t.Errorf("%s: general = %+v, crl = %q", file, c.General, c.CRL.ListenAddr())
		}
	}
}

func TestNewFile(t *testing.T) {
	if b := NewFile(Settings{}); strings.Contains(string(b), "data_dir") {
		t.Error("NewFile writes data_dir")
	}
	c, err := Parse(NewFile(Settings{Listen: ":9443", HTTPS: true}), "/srv")
	if err != nil {
		t.Fatal(err)
	}
	g := c.General
	if g.DataDir != "/srv/data" || g.Listen != ":9443" || !g.TLS() || g.TLSCert != "" || g.PasswordHash != "" || c.CRL.ListenAddr() != "" {
		t.Fatalf("config = %+v %q", g, c.CRL.ListenAddr())
	}
	c, err = Parse(NewFile(Settings{Listen: ":80", CRLListen: ":9080", TLSCert: "tls.crt", TLSKey: "tls.key"}), "/srv")
	if err != nil {
		t.Fatal(err)
	}
	g = c.General
	if g.TLS() || g.TLSCert != "/srv/tls.crt" || g.TLSKey != "/srv/tls.key" || c.CRL.ListenAddr() != ":9080" {
		t.Fatalf("config = %+v %q", g, c.CRL.ListenAddr())
	}
}

func TestRemovePasswordHash(t *testing.T) {
	const rest = "general:\n  listen: \":9080\"\n  # my note\n  https: true # yes\n"
	for name, tc := range map[string]struct{ in, want string }{
		"written by setup": {"general:\n  listen: \":9080\"\n  # Hash of the server password that protects the whole web UI.\n" +
			"  # Change it with: openkca setup\n  password_hash: \"$argon2id$x\"\n  # my note\n  https: true # yes\n", rest},
		"own comment stays": {"general:\n  # mine\n  password_hash: x # old\n  https: true\n", "general:\n  # mine\n  https: true\n"},
		"last line":         {"general:\n  https: true\n  password_hash: x", "general:\n  https: true\n"},
		"only key":          {"general:\n  password_hash: x\ncrl:\n  listen: \"\"\n", "general:\ncrl:\n  listen: \"\"\n"},
		"windows":           {"general:\r\n  password_hash: x\r\n  https: true\r\n", "general:\r\n  https: true\r\n"},
		"none":              {rest, rest},
		"empty":             {"", ""},
	} {
		got, err := RemovePasswordHash([]byte(tc.in))
		if err != nil || string(got) != tc.want {
			t.Errorf("%s: %v\n%s", name, err, got)
			continue
		}
		if _, err := Parse(got, "/srv"); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := RemovePasswordHash([]byte("general: {password_hash: x, https: true}\n")); err == nil {
		t.Error("a flow mapping was edited")
	}
}
