package est

import (
	"reflect"
	"strings"
	"testing"

	"github.com/mailsvb/openkca/internal/issuance"
)

// testConfig is the default with credentials.
func testConfig() Config {
	c := Default()
	c.Auth = Auth{User: "device", PassHash: "$argon2id$placeholder"}
	return c
}

func TestValidate(t *testing.T) {
	if r := testConfig().Validate(); len(r) > 0 {
		t.Fatalf("test config: %v", r)
	}
	if r := Default().Validate(); len(r) != 2 {
		t.Errorf("default without credentials: %v", r)
	}
	if !Default().Auth.Reenroll {
		t.Error("re-enrollment is off by default")
	}
	for _, tt := range []struct {
		name string
		mod  func(c *Config)
		want string
	}{
		{"version", func(c *Config) { c.Version = 7 }, "version 7"},
		{"user", func(c *Config) { c.Auth.User = " " }, "no user name"},
		{"password", func(c *Config) { c.Auth.PassHash = "" }, "no password"},
		{"rules", func(c *Config) { c.Keys = issuance.KeyRules{} }, "no key type"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := testConfig()
			tt.mod(&c)
			if r := c.Validate(); !strings.Contains(strings.Join(r, "\n"), tt.want) {
				t.Errorf("want %q in %q", tt.want, r)
			}
		})
	}
}

func TestConfigJSON(t *testing.T) {
	c := testConfig()
	c.Version = 0
	c.SAN.IP = issuance.IPRule{Enabled: true, CIDRs: []string{"10.0.0.0/8"}}
	c.Subject.Rules = append(c.Subject.Rules, issuance.DNRule{Attr: "O", Mode: issuance.ModeFixed, Value: "Acme"})
	c.SAN.CopySANToCN, c.Preset = true, "p:tls-client"
	b, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	got, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	c.Version = Version
	if !reflect.DeepEqual(got, c) {
		t.Errorf("round trip:\n got %+v\nwant %+v", got, c)
	}
	if _, err := Parse([]byte(`{"version":3}`)); err == nil {
		t.Error("version 3 accepted")
	}
	if _, err := Parse([]byte(`{`)); err == nil {
		t.Error("bad JSON accepted")
	}
}

// storedConfig is what storedDefault holds: a connector from when new ones
// took RSA from 2048 bits and no ML-DSA keys. An update keeps that.
func storedConfig() Config {
	c := testConfig()
	c.Keys.RSAMinBits, c.Keys.MLDSA = 2048, nil
	return c
}

// TestStoredFormat keeps the stored JSON as it is: databases hold it.
func TestStoredFormat(t *testing.T) {
	b, err := storedConfig().Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != storedDefault {
		t.Errorf("stored as\n%s\nwant\n%s", b, storedDefault)
	}
}

// TestUpgrade reads a config as version 1 stored it.
func TestUpgrade(t *testing.T) {
	old := strings.NewReplacer(`"version":2`, `"version":1`, `,"backdate":60`, "").Replace(storedDefault)
	if strings.Contains(old, "backdate") {
		t.Fatal(old)
	}
	c, err := Parse([]byte(old))
	if err != nil || !reflect.DeepEqual(c, storedConfig()) {
		t.Errorf("%v\n got %+v\nwant %+v", err, c, storedConfig())
	}
	// 0 is a choice, which stays.
	c.Backdate = 0
	b, _ := c.Marshal()
	if c, err = Parse(b); err != nil || c.Backdate != 0 {
		t.Errorf("backdating switched off: %d %v", c.Backdate, err)
	}
}

const storedDefault = `{"version":2,"auth":{"user":"device","pass_hash":"$argon2id$placeholder","reenroll":false},"keys":{"rsa_min_bits":2048,"rsa_max_bits":0,"ec_curves":["P-256","P-384"],"eddsa":null,"mldsa":null,"slhdsa":null,"composite":null,"min_csr_hash":"SHA-256"},"subject":{"rules":[{"attr":"CN","mode":"optional"}],"unlisted":"drop"},"san":{"dns":{"enabled":true,"patterns":["*.internal","*.local"]},"ip":{"enabled":true,"cidrs":["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"]},"email":{"enabled":false,"domains":null},"uri":{"enabled":false,"prefixes":null},"wildcards":true,"max":10,"copy_cn":true,"copy_email":false,"copy_san_cn":true},"profile":{"ID":0,"Name":"","Comment":"","Subject":null,"Ext":{"CA":2,"BCCritical":false,"PathLen":"","SubKey":true,"AuthKey":true,"KeyUse":21,"KUCritical":true,"EKU":["clientAuth"],"EKUCrit":false,"NameCons":"","SubAltName":"","IssAltName":"","CRLDist":"","AuthInfAcc":"","OCSPStaple":false,"NSCertType":0,"NSComment":"","NSBaseURL":"","NSRevocationURL":"","NSCARevocationURL":"","NSRenewalURL":"","NSCAPolicyURL":"","NSSSLServerName":"","AdvExt":"","PubCDP":false,"PubAIA":false,"CRLMirrors":null,"CAIssuers":null},"Validity":{"N":1,"Unit":2,"Midnight":false,"NoExpiry":false},"Source":0},"backdate":60}`
