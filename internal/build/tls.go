package build

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"

	"github.com/cmohrb/fatcat-mqtt/internal/config"
)

// BuildTLSConfig converts our config into a *tls.Config. Returns nil if the
// listener has no TLS section.
func BuildTLSConfig(t *config.TLSConfig) (*tls.Config, error) {
	if t == nil {
		return nil, nil
	}

	cert, err := tls.LoadX509KeyPair(t.CertFile, t.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load key pair: %w", err)
	}

	out := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}

	if t.ClientCAFile != "" {
		pool, err := loadCAPool(t.ClientCAFile)
		if err != nil {
			return nil, err
		}
		out.ClientCAs = pool
	}

	if t.RequireClientCert {
		out.ClientAuth = tls.RequireAndVerifyClientCert
	}

	return out, nil
}

func loadCAPool(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read client CA %q: %w", path, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("client CA file contains no valid PEM certificates")
	}
	return pool, nil
}
