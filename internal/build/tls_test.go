package build

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// writeSelfSignedCert generates a throwaway self-signed cert/key pair and
// returns their file paths.
func writeSelfSignedCert(t *testing.T) (certPath, keyPath string) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}

	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IsCA:         true,
		BasicConstraintsValid: true,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}

	dir := t.TempDir()
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")

	certPEM, err := os.Create(certPath)
	if err != nil {
		t.Fatalf("create cert file: %v", err)
	}
	if err := pem.Encode(certPEM, &pem.Block{Type: "CERTIFICATE", Bytes: derBytes}); err != nil {
		t.Fatalf("encode cert: %v", err)
	}
	certPEM.Close()

	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM, err := os.Create(keyPath)
	if err != nil {
		t.Fatalf("create key file: %v", err)
	}
	if err := pem.Encode(keyPEM, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes}); err != nil {
		t.Fatalf("encode key: %v", err)
	}
	keyPEM.Close()

	return certPath, keyPath
}

func TestBuildTLSConfig_NilReturnsNil(t *testing.T) {
	got, err := BuildTLSConfig(nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != nil {
		t.Fatalf("expected nil tls.Config, got %#v", got)
	}
}

func TestBuildTLSConfig_LoadsCertificate(t *testing.T) {
	// We're not using config.TLSConfig here directly to keep this test
	// independent of the config package's import paths.
	certPath, keyPath := writeSelfSignedCert(t)

	got, err := BuildTLSConfig(testTLSConfig(certPath, keyPath, "", false))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got.Certificates) != 1 {
		t.Fatalf("expected 1 certificate, got %d", len(got.Certificates))
	}
	if got.MinVersion != tls.VersionTLS12 {
		t.Fatalf("expected MinVersion TLS1.2, got %x", got.MinVersion)
	}
	if got.ClientAuth != tls.NoClientCert {
		t.Fatalf("expected NoClientCert, got %v", got.ClientAuth)
	}
}

func TestBuildTLSConfig_MutualTLSEnabled(t *testing.T) {
	certPath, keyPath := writeSelfSignedCert(t)

	got, err := BuildTLSConfig(testTLSConfig(certPath, keyPath, certPath, true))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatalf("expected RequireAndVerifyClientCert, got %v", got.ClientAuth)
	}
	if got.ClientCAs == nil {
		t.Fatal("expected ClientCAs pool to be populated")
	}
}

func TestBuildTLSConfig_MissingCertFile(t *testing.T) {
	_, err := BuildTLSConfig(testTLSConfig("/nonexistent/cert.pem", "/nonexistent/key.pem", "", false))
	if err == nil {
		t.Fatal("expected error for missing cert")
	}
}

func TestBuildTLSConfig_InvalidCAFile(t *testing.T) {
	certPath, keyPath := writeSelfSignedCert(t)
	dir := t.TempDir()
	badCA := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(badCA, []byte("not a pem"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := BuildTLSConfig(testTLSConfig(certPath, keyPath, badCA, true))
	if err == nil {
		t.Fatal("expected error for invalid CA PEM")
	}
}
