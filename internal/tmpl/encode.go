package tmpl

import (
	"encoding/binary"
	"maps"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/mailsvb/openkca/internal/pki"
)

// Keys are the settings of a template: every one carries all of them.
var Keys = []string{"nameCons", "subAltName", "issAltName", "crlDist", "authInfAcc", "nsCertType", "nsComment",
	"nsBaseUrl", "nsRevocationUrl", "nsCARevocationUrl", "nsRenewalUrl", "nsCaPolicyUrl", "nsSslServerName",
	"ca", "bcCritical", "ekuCritical", "kuCritical", "subKey", "authKey", "basicPath", "validN", "validM",
	"validMidn", "keyUse", "eKeyUse", "adv_ext", "noWellDefinedExpDate", "OCSPstaple"}

// OpenKCA's own keys, kept in its database but not in template files:
// whether a certificate made from the template gets the issuer's published
// CRL (CDP) and certificate (AIA caIssuers) and the address of OpenKCA's
// OCSP responder (AIA OCSP).
const (
	KeyPubCDP  = "okca.pubCDP"
	KeyPubAIA  = "okca.pubAIA"
	KeyPubOCSP = "okca.pubOCSP"
)

// IsOwnKey reports whether a settings key is OpenKCA's own;
// Encode leaves such keys out.
func IsOwnKey(k string) bool { return strings.HasPrefix(k, "okca.") }

func putQString(b []byte, s string) []byte {
	u := utf16.Encode([]rune(s))
	b = binary.BigEndian.AppendUint32(b, uint32(2*len(u)))
	for _, c := range u {
		b = binary.BigEndian.AppendUint16(b, c)
	}
	return b
}

// Encode writes a version 10 template: DER subject, then the settings
// (without OpenKCA's own keys, and with a validity in hours, which the
// format does not know, rounded up to days) as a QDataStream QMap<QString,QString>. Entries are written in descending key
// order, as Qt 5's QDataStream writes a QMap.
func Encode(t *Template) []byte {
	subject := t.Subject
	if len(subject) == 0 {
		subject = []byte{0x30, 0x00}
	}
	settings := t.Settings
	if v := t.Validity(); v.Unit == Hours {
		settings = maps.Clone(settings)
		settings["validN"], settings["validM"] = strconv.Itoa((v.N+23)/24), strconv.Itoa(Days)
	}
	keys := make([]string, 0, len(settings))
	for k := range settings {
		if !IsOwnKey(k) {
			keys = append(keys, k)
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(keys)))
	b := append([]byte(nil), subject...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(keys)))
	for _, k := range keys {
		b = putQString(b, k)
		b = putQString(b, settings[k])
	}
	return b
}

// Units of a Validity: the values of validM. Hours are OpenKCA's own.
const (
	Days = iota
	Months
	Years
	Hours
)

// Validity is the template's validity: validN units of validM, midnight and
// "no well-defined expiration".
type Validity struct {
	N        int
	Unit     int
	Midnight bool
	NoExpiry bool
}

// Span returns the validity period that starts at from: N hours, days,
// months or years later; with Midnight from 00:00:00 to 23:59:59 UTC, unless
// it is in hours.
func (v Validity) Span(from time.Time) (notBefore, notAfter time.Time) {
	nb, na := from, from
	switch v.Unit {
	case Hours:
		return nb, nb.Add(time.Duration(v.N) * time.Hour)
	case Years:
		na = nb.AddDate(v.N, 0, 0)
	case Months:
		na = nb.AddDate(0, v.N, 0)
	default:
		na = nb.AddDate(0, 0, v.N)
	}
	if v.Midnight {
		nb = time.Date(nb.Year(), nb.Month(), nb.Day(), 0, 0, 0, 0, time.UTC)
		na = time.Date(na.Year(), na.Month(), na.Day(), 23, 59, 59, 0, time.UTC)
	}
	return nb, na
}

func on(s string) bool { return s == "1" || strings.EqualFold(s, "true") }

func bit(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func atoi(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}

// Spec maps the template keys onto the editor's extension fields.
func (t *Template) Spec() pki.ExtSpec {
	s := t.Settings
	spec := pki.ExtSpec{
		CA: atoi(s["ca"]), BCCritical: on(s["bcCritical"]), PathLen: s["basicPath"],
		SubKey: on(s["subKey"]), AuthKey: on(s["authKey"]),
		KeyUse: atoi(s["keyUse"]), KUCritical: on(s["kuCritical"]), EKUCrit: on(s["ekuCritical"]),
		NameCons: s["nameCons"], SubAltName: s["subAltName"], IssAltName: s["issAltName"],
		CRLDist: s["crlDist"], AuthInfAcc: s["authInfAcc"], OCSPStaple: on(s["OCSPstaple"]),
		NSCertType: atoi(s["nsCertType"]), NSComment: s["nsComment"], NSBaseURL: s["nsBaseUrl"],
		NSRevocationURL: s["nsRevocationUrl"], NSCARevocationURL: s["nsCARevocationUrl"],
		NSRenewalURL: s["nsRenewalUrl"], NSCAPolicyURL: s["nsCaPolicyUrl"], NSSSLServerName: s["nsSslServerName"],
		AdvExt: s["adv_ext"], PubCDP: on(s[KeyPubCDP]), PubAIA: on(s[KeyPubAIA]), PubOCSP: on(s[KeyPubOCSP]),
	}
	for _, e := range strings.Split(s["eKeyUse"], ",") {
		if e = strings.TrimSpace(e); e != "" {
			spec.EKU = append(spec.EKU, e)
		}
	}
	return spec
}

// Validity returns the template's validity settings.
func (t *Template) Validity() Validity {
	s := t.Settings
	return Validity{N: atoi(s["validN"]), Unit: atoi(s["validM"]), Midnight: on(s["validMidn"]), NoExpiry: on(s["noWellDefinedExpDate"])}
}

// New builds a template from editor values. All of Keys are
// present.
func New(subject []byte, spec pki.ExtSpec, v Validity) *Template {
	s := map[string]string{}
	for _, k := range Keys {
		s[k] = ""
	}
	s["ca"] = strconv.Itoa(spec.CA)
	s["bcCritical"] = bit(spec.BCCritical)
	if p := strings.TrimSpace(spec.PathLen); p != "" {
		s["basicPath"] = strconv.Itoa(atoi(p))
	}
	s["subKey"], s["authKey"] = bit(spec.SubKey), bit(spec.AuthKey)
	s["keyUse"], s["kuCritical"] = strconv.Itoa(spec.KeyUse), bit(spec.KUCritical)
	s["eKeyUse"], s["ekuCritical"] = strings.Join(spec.EKU, ", "), bit(spec.EKUCrit)
	s["nameCons"], s["subAltName"], s["issAltName"] = spec.NameCons, spec.SubAltName, spec.IssAltName
	s["crlDist"], s["authInfAcc"], s["OCSPstaple"] = spec.CRLDist, spec.AuthInfAcc, bit(spec.OCSPStaple)
	s["nsCertType"], s["nsComment"] = strconv.Itoa(spec.NSCertType), spec.NSComment
	s["nsBaseUrl"], s["nsRevocationUrl"], s["nsCARevocationUrl"] = spec.NSBaseURL, spec.NSRevocationURL, spec.NSCARevocationURL
	s["nsRenewalUrl"], s["nsCaPolicyUrl"], s["nsSslServerName"] = spec.NSRenewalURL, spec.NSCAPolicyURL, spec.NSSSLServerName
	s["adv_ext"] = spec.AdvExt
	s[KeyPubCDP], s[KeyPubAIA], s[KeyPubOCSP] = bit(spec.PubCDP), bit(spec.PubAIA), bit(spec.PubOCSP)
	s["validN"], s["validM"] = strconv.Itoa(v.N), strconv.Itoa(v.Unit)
	s["validMidn"], s["noWellDefinedExpDate"] = bit(v.Midnight), bit(v.NoExpiry)
	return &Template{Subject: subject, Settings: s}
}

// maxHours is up to which length a period that is no whole number of days
// counts in hours.
const maxHours = 14 * 24

// PeriodOf measures a period in hours if it is short and no whole number of
// days, else in days, both rounded.
func PeriodOf(from, to time.Time) (n, unit int) {
	h := int(to.Sub(from).Round(time.Hour) / time.Hour)
	if h > 0 && h < maxHours && h%24 != 0 {
		return h, Hours
	}
	return int(to.Sub(from).Hours()/24 + 0.5), Days
}

// ValidityFromDates derives validN/validM:
// days up to 60, then months up to 24, then years.
func ValidityFromDates(days int) (n, unit int) {
	if days > 60 {
		days /= 30
		if days > 24 {
			return days / 12, 2
		}
		return days, 1
	}
	return days, 0
}
