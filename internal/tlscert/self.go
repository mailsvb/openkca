package tlscert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/mailsvb/openkca/internal/auth"
)

// Self-issued certificate parameters (Agreed decisions).
const (
	SelfCN       = "OpenKCA"
	SelfValidity = 365 * 24 * time.Hour
)

// SelfSANs are the names in the self-issued certificate.
var SelfSANs = struct {
	DNS []string
	IP  []net.IP
}{[]string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}}

// selfIssued returns the self-issued certificate of the data folder. It is
// (re)generated when it is missing, unreadable or expired.
func selfIssued(dataDir string, now time.Time) (*tls.Certificate, error) {
	certFile := filepath.Join(dataDir, auth.StateDir, "tls.crt")
	keyFile := filepath.Join(dataDir, auth.StateDir, "tls.key")
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err == nil && now.After(cert.Leaf.NotAfter) {
		err = errors.New("certificate expired")
	}
	if err != nil {
		slog.Info("generating self-issued TLS certificate", "cn", SelfCN, "file", certFile, "reason", err)
		if err := generateSelf(certFile, keyFile); err != nil {
			return nil, err
		}
		if cert, err = tls.LoadX509KeyPair(certFile, keyFile); err != nil {
			return nil, err
		}
	}
	return &cert, nil
}

func generateSelf(certFile, keyFile string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return err
	}
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: SelfCN},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(SelfValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              SelfSANs.DNS,
		IPAddresses:           SelfSANs.IP,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(certFile), 0o700); err != nil {
		return err
	}
	if err := auth.WriteFileAtomic(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return err
	}
	return auth.WriteFileAtomic(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}
