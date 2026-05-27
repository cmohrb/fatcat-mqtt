package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func TestLoadFromFile_AnonymousMinimal(t *testing.T) {
	path := writeConfig(t, `
[[listeners]]
id = "tcp"
address = ":1883"

[auth]
mode = "anonymous"
`)

	cfg, err := LoadFromFile(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cfg.Listeners) != 1 {
		t.Fatalf("expected 1 listener, got %d", len(cfg.Listeners))
	}
	if cfg.Auth.Mode != AuthModeAnonymous {
		t.Fatalf("expected anonymous mode, got %q", cfg.Auth.Mode)
	}
}

func TestLoadFromFile_PasswordWithACL(t *testing.T) {
	path := writeConfig(t, `
[[listeners]]
id = "tcp"
address = ":1883"

[auth]
mode = "password"

[[auth.users]]
username = "alice"
password = "s3cret"

[[auth.acl]]
username = "alice"
  [auth.acl.filters]
  "sensors/#" = 1
`)

	cfg, err := LoadFromFile(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Auth.Users[0].Username != "alice" {
		t.Fatalf("user not parsed")
	}
	if cfg.Auth.ACL[0].Filters["sensors/#"] != 1 {
		t.Fatalf("acl filter not parsed: %#v", cfg.Auth.ACL)
	}
}

func TestLoadFromFile_ValidationErrors(t *testing.T) {
	cases := []struct {
		name      string
		body      string
		wantMatch string
	}{
		{
			name: "no listeners",
			body: `
[auth]
mode = "anonymous"
`,
			wantMatch: "at least one listener",
		},
		{
			name: "listener missing address",
			body: `
[[listeners]]
id = "tcp"

[auth]
mode = "anonymous"
`,
			wantMatch: "address is required",
		},
		{
			name: "duplicate listener id",
			body: `
[[listeners]]
id = "tcp"
address = ":1883"

[[listeners]]
id = "tcp"
address = ":1884"

[auth]
mode = "anonymous"
`,
			wantMatch: "duplicate id",
		},
		{
			name: "auth mode missing",
			body: `
[[listeners]]
id = "tcp"
address = ":1883"
`,
			wantMatch: "auth.mode is required",
		},
		{
			name: "auth mode unknown",
			body: `
[[listeners]]
id = "tcp"
address = ":1883"

[auth]
mode = "bogus"
`,
			wantMatch: "not supported",
		},
		{
			name: "password without users",
			body: `
[[listeners]]
id = "tcp"
address = ":1883"

[auth]
mode = "password"
`,
			wantMatch: "at least one user",
		},
		{
			name: "tls without cert",
			body: `
[[listeners]]
id = "tcp"
address = ":1883"
  [listeners.tls]
  key_file = "/dev/null"

[auth]
mode = "anonymous"
`,
			wantMatch: "cert_file and key_file",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConfig(t, tc.body)
			_, err := LoadFromFile(path)
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if !strings.Contains(err.Error(), tc.wantMatch) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantMatch)
			}
		})
	}
}

func TestLoadFromFile_RequireClientCertNeedsCA(t *testing.T) {
	// Create dummy files so cert/key existence checks pass and we hit the
	// require_client_cert validation.
	dir := t.TempDir()
	cert := filepath.Join(dir, "c.pem")
	key := filepath.Join(dir, "k.pem")
	if err := os.WriteFile(cert, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	body := `
[[listeners]]
id = "tcp"
address = ":1883"
  [listeners.tls]
  cert_file = "` + cert + `"
  key_file  = "` + key + `"
  require_client_cert = true

[auth]
mode = "anonymous"
`
	path := writeConfig(t, body)
	_, err := LoadFromFile(path)
	if err == nil || !strings.Contains(err.Error(), "client_ca_file") {
		t.Fatalf("expected client_ca_file error, got %v", err)
	}
}
