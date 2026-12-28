// Package index renders certificates as lines of an OpenSSL "ca" style
// index, as "openssl ocsp -index" reads it, for the export.
package index

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mailsvb/openkca/internal/cadir"
	"github.com/mailsvb/openkca/internal/db"
	"github.com/mailsvb/openkca/internal/pki"
)

// openssl ca knows these reasons in the revocation field (apps/ca.c).
var opensslReasons = map[int]string{0: "unspecified", 1: "keyCompromise", 2: "CACompromise", 3: "affiliationChanged",
	4: "superseded", 5: "cessationOfOperation", 6: "certificateHold", 8: "removeFromCRL"}

// indexTime formats a time like OpenSSL's ASN1 time strings: UTCTime
// (YYMMDDHHMMSSZ) until 2049, GeneralizedTime from 2050.
func indexTime(t time.Time) string {
	t = t.UTC()
	if t.Year() < 2050 {
		return t.Format("060102150405Z")
	}
	return t.Format("20060102150405Z")
}

// oneline renders a name like X509_NAME_oneline: "/C=DE/O=Org/CN=Name",
// with bytes outside printable ASCII escaped as \xHH.
func oneline(der []byte) string {
	entries, err := pki.ParseName(der)
	if err != nil {
		return "/"
	}
	var b strings.Builder
	for _, e := range entries {
		b.WriteString("/" + e.Short + "=")
		for _, c := range []byte(e.Value) {
			if c < 0x20 || c > 0x7e {
				fmt.Fprintf(&b, "\\x%02X", c)
			} else {
				b.WriteByte(c)
			}
		}
	}
	return b.String()
}

// Entry renders one index line for a certificate.
func Entry(c *db.Cert, rev *db.Revocation, now time.Time) string {
	status, revField := "V", ""
	switch {
	case rev != nil:
		status = "R"
		revField = indexTime(rev.Date)
		if r, ok := opensslReasons[rev.ReasonBit]; ok && rev.ReasonBit != 0 {
			revField += "," + r
		}
	case now.Before(c.NotBefore) || (!c.NotAfter.Equal(pki.NoExpiry) && now.After(c.NotAfter)):
		status = "E"
	}
	return fmt.Sprintf("%s\t%s\t%s\t%s\tunknown\t%s\n", status, indexTime(c.NotAfter), revField, c.Serial, oneline(c.Subject))
}

// files are what OpenKCA kept in every CA's folder (package cadir) before
// it answered OCSP requests itself.
var files = []string{"index.txt", "index.txt.attr"}

// RemoveFiles deletes the index files that earlier versions kept current
// for "openssl ocsp -index", and folders that held nothing else. A stale
// index would report revoked certificates as valid.
func RemoveFiles(dir, dbName string) error {
	base := cadir.Base(dir, dbName)
	entries, err := os.ReadDir(base)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		// Only CA folders; anything else in the database's folder is not ours.
		if !e.IsDir() || !cadir.IsUUID(e.Name()) {
			continue
		}
		folder := filepath.Join(base, e.Name())
		for _, f := range files {
			if err := os.Remove(filepath.Join(folder, f)); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
		os.Remove(folder) // fails unless it is empty
	}
	return nil
}
