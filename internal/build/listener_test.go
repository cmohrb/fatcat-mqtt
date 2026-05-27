package build

import (
	"testing"

	"github.com/cmohrb/fatcat-mqtt/internal/config"
)

// testTLSConfig is a small constructor used by the TLS and listener tests to
// avoid repeating the same struct-literal boilerplate.
func testTLSConfig(certFile, keyFile, caFile string, requireClient bool) *config.TLSConfig {
	return &config.TLSConfig{
		CertFile:          certFile,
		KeyFile:           keyFile,
		ClientCAFile:      caFile,
		RequireClientCert: requireClient,
	}
}

func TestBuildListener_TCPPlain(t *testing.T) {
	l, err := BuildListener(config.ListenerConfig{
		ID:      "tcp1",
		Address: ":0",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if l.ID() != "tcp1" {
		t.Fatalf("listener id mismatch: %q", l.ID())
	}
	if l.Protocol() != "tcp" {
		t.Fatalf("expected protocol tcp, got %q", l.Protocol())
	}
}

func TestBuildListener_TCPWithTLS(t *testing.T) {
	certPath, keyPath := writeSelfSignedCert(t)

	l, err := BuildListener(config.ListenerConfig{
		ID:      "tls1",
		Address: ":0",
		TLS:     testTLSConfig(certPath, keyPath, "", false),
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// A TCP listener with TLS still reports "tcp" via Protocol().
	if l.Protocol() != "tcp" {
		t.Fatalf("expected protocol tcp, got %q", l.Protocol())
	}
}

func TestBuildListener_Websocket(t *testing.T) {
	l, err := BuildListener(config.ListenerConfig{
		ID:        "ws1",
		Address:   ":0",
		Websocket: true,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if l.Protocol() != "ws" {
		t.Fatalf("expected protocol ws, got %q", l.Protocol())
	}
}

func TestBuildListener_WebsocketWithTLS(t *testing.T) {
	certPath, keyPath := writeSelfSignedCert(t)

	l, err := BuildListener(config.ListenerConfig{
		ID:        "wss1",
		Address:   ":0",
		Websocket: true,
		TLS:       testTLSConfig(certPath, keyPath, "", false),
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Websocket with TLSConfig should report "wss".
	if l.Protocol() != "wss" {
		t.Fatalf("expected protocol wss, got %q", l.Protocol())
	}
}

func TestBuildListener_BadTLSPropagatesError(t *testing.T) {
	_, err := BuildListener(config.ListenerConfig{
		ID:      "broken",
		Address: ":0",
		TLS:     testTLSConfig("/nope/cert", "/nope/key", "", false),
	})
	if err == nil {
		t.Fatal("expected error from bad cert paths")
	}
}
