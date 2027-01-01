package acme

import (
	"strings"
	"testing"

	"github.com/mailsvb/openkca/internal/db"
)

func TestBindingNames(t *testing.T) {
	l, err := ParseBindingNames([]string{"*.Lab.Internal.", "nas.internal", "10.1.2.3/8", "192.0.2.7", "fd00::1/64", "nas.internal"})
	if got := strings.Join(l, " "); err != nil || got != "*.lab.internal nas.internal 10.0.0.0/8 192.0.2.7/32 fd00::/64" {
		t.Fatalf("%s %v", got, err)
	}
	for _, bad := range []string{"", "a b", "*.*.internal", "10.0.0.0/33", "a_b.internal", "http://x"} {
		if _, err := ParseBindingNames([]string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, tt := range []struct {
		names string
		name  db.ACMEName
		want  bool
	}{
		{"", db.ACMEName{Type: "dns", Value: "x.example"}, true},
		{"", db.ACMEName{Type: "ip", Value: "192.0.2.1"}, true},
		{"*.lab.internal", db.ACMEName{Type: "dns", Value: "a.lab.internal"}, true},
		{"*.lab.internal", db.ACMEName{Type: "dns", Value: "a.b.lab.internal"}, true},
		{"*.lab.internal", db.ACMEName{Type: "dns", Value: "*.lab.internal"}, true},
		{"*.lab.internal", db.ACMEName{Type: "dns", Value: "lab.internal"}, false},
		{"*.lab.internal", db.ACMEName{Type: "dns", Value: "evil-lab.internal"}, false},
		{"*.lab.internal", db.ACMEName{Type: "ip", Value: "10.0.0.1"}, false},
		{"lab.internal", db.ACMEName{Type: "dns", Value: "*.lab.internal"}, false},
		{"*", db.ACMEName{Type: "dns", Value: "*.example.org"}, true},
		{"*", db.ACMEName{Type: "ip", Value: "10.0.0.1"}, false},
		{"10.0.0.0/8", db.ACMEName{Type: "ip", Value: "10.9.9.9"}, true},
		{"10.0.0.0/8", db.ACMEName{Type: "ip", Value: "11.0.0.1"}, false},
		{"10.0.0.0/8", db.ACMEName{Type: "dns", Value: "a.internal"}, false},
		{"10.0.0.0/8", db.ACMEName{Type: "email", Value: "a@b"}, false},
	} {
		if got := BindingAllows(strings.Fields(tt.names), tt.name); got != tt.want {
			t.Errorf("%q, %v: %t", tt.names, tt.name, got)
		}
	}
}
