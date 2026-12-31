package tmpl

import (
	"bytes"
	"encoding/base64"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mailsvb/openkca/internal/pki"
)

// qs encodes s as a QDataStream QString.
func qs(s string) []byte {
	var b bytes.Buffer
	u := []rune(s)
	enc := make([]byte, 0, 2*len(u))
	for _, r := range u {
		enc = append(enc, byte(r>>8), byte(r))
	}
	n := uint32(len(enc))
	b.Write([]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
	b.Write(enc)
	return b.Bytes()
}

func TestDecodeV10(t *testing.T) {
	blob := []byte{0x30, 0x00, 0, 0, 0, 2}
	blob = append(blob, qs("validN")...)
	blob = append(blob, qs("365")...)
	blob = append(blob, qs("keyUseCritical")...)
	blob = append(blob, qs("1")...)
	tp, err := Decode(blob, 10)
	if err != nil {
		t.Fatal(err)
	}
	if tp.Settings["validN"] != "365" || tp.Settings["kuCritical"] != "1" || len(tp.Settings) != 2 {
		t.Fatalf("settings %v", tp.Settings)
	}
}

func TestDecodeFixtureBlob(t *testing.T) {
	// templates.template of the CA template in testdata/xdb/sample.xdb
	data, err := os.ReadFile("testdata/ca-template.b64")
	if err != nil {
		t.Skip(err)
	}
	blob, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	tp, err := Decode(blob, 10)
	if err != nil {
		t.Fatal(err)
	}
	if tp.Settings["ca"] != "1" || tp.Settings["validN"] == "" {
		t.Fatalf("settings %v", tp.Settings)
	}
}

func TestEncodeRoundTrip(t *testing.T) {
	data, _ := os.ReadFile("testdata/ca-template.b64")
	blob, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	tp, err := Decode(blob, 10)
	if err != nil {
		t.Fatal(err)
	}
	// XCA's own blob is reproduced byte for byte
	if !bytes.Equal(Encode(tp), blob) {
		t.Fatal("Encode differs from XCA's encoding")
	}
	spec := tp.Spec()
	if spec.CA != 1 || !spec.BCCritical || spec.KeyUse != 96 || spec.NSCertType != 112 || !spec.SubKey || spec.AuthKey {
		t.Fatalf("spec %+v", spec)
	}
	n := New(tp.Subject, spec, tp.Validity())
	back, err := Decode(Encode(n), 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"ca", "bcCritical", "keyUse", "nsCertType", "validN", "validM", "subKey", "nsComment"} {
		if back.Settings[k] != tp.Settings[k] {
			t.Errorf("%s: %q, XCA %q", k, back.Settings[k], tp.Settings[k])
		}
	}
	if n, u := ValidityFromDates(3650); n != 10 || u != 2 {
		t.Fatalf("validity %d %d", n, u)
	}
}

func TestHours(t *testing.T) {
	from := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	if nb, na := (Validity{N: 30, Unit: Hours, Midnight: true}).Span(from); !nb.Equal(from) || !na.Equal(from.Add(30*time.Hour)) {
		t.Errorf("30 hours: %s .. %s", nb, na)
	}
	for _, tt := range []struct {
		d       time.Duration
		n, unit int
	}{
		{6 * time.Hour, 6, Hours}, {160 * time.Hour, 160, Hours}, {24 * time.Hour, 1, Days}, {48*time.Hour - time.Second, 2, Days},
		{30 * time.Minute, 1, Hours}, {time.Minute, 0, Days}, {90*24*time.Hour + time.Hour, 90, Days}, {397 * 24 * time.Hour, 397, Days},
	} {
		if n, unit := PeriodOf(from, from.Add(tt.d)); n != tt.n || unit != tt.unit {
			t.Errorf("%v: %d of unit %d, want %d of %d", tt.d, n, unit, tt.n, tt.unit)
		}
	}
	// Kept in OpenKCA, rounded up to days in the XCA format.
	x := New(nil, pki.ExtSpec{}, Validity{N: 25, Unit: Hours})
	if v := x.Validity(); v.N != 25 || v.Unit != Hours {
		t.Errorf("kept as %+v", v)
	}
	got, err := Decode(Encode(x), 10)
	if err != nil {
		t.Fatal(err)
	}
	if v := got.Validity(); v.N != 2 || v.Unit != Days {
		t.Errorf("exported as %+v, want 2 days", v)
	}
	if v := x.Validity(); v.Unit != Hours {
		t.Errorf("the export changed the template to %+v", v)
	}
}
