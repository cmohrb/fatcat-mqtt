package build

import (
	"strings"
	"testing"

	"github.com/cmohrb/fatcat-mqtt/internal/config"

	"github.com/mochi-mqtt/server/v2/hooks/auth"
)

func TestBuildAuthHook_Anonymous(t *testing.T) {
	got, err := BuildAuthHook(config.AuthConfig{Mode: config.AuthModeAnonymous})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, ok := got.Hook.(*auth.AllowHook); !ok {
		t.Fatalf("expected *auth.AllowHook, got %T", got.Hook)
	}
	if got.Options != nil {
		t.Fatalf("expected nil options for anonymous, got %#v", got.Options)
	}
}

func TestBuildAuthHook_PasswordLedger(t *testing.T) {
	cfg := config.AuthConfig{
		Mode: config.AuthModePassword,
		Users: []config.UserConfig{
			{Username: "alice", Password: "s3cret"},
			{Username: "bob", Password: "hunter2"},
		},
	}

	got, err := BuildAuthHook(cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, ok := got.Hook.(*auth.Hook); !ok {
		t.Fatalf("expected *auth.Hook, got %T", got.Hook)
	}

	opts, ok := got.Options.(*auth.Options)
	if !ok || opts.Ledger == nil {
		t.Fatalf("expected *auth.Options with ledger, got %#v", got.Options)
	}

	user, ok := opts.Ledger.Users["alice"]
	if !ok {
		t.Fatal("alice not in ledger")
	}
	if string(user.Password) != "s3cret" {
		t.Fatalf("alice password mismatch: %q", user.Password)
	}
	if len(opts.Ledger.Users) != 2 {
		t.Fatalf("expected 2 users in ledger, got %d", len(opts.Ledger.Users))
	}
}

func TestBuildAuthHook_PasswordACLAttached(t *testing.T) {
	cfg := config.AuthConfig{
		Mode: config.AuthModePassword,
		Users: []config.UserConfig{
			{Username: "alice", Password: "s3cret"},
		},
		ACL: []config.ACLRuleEntry{
			{
				Username: "alice",
				Filters: map[string]int{
					"sensors/#": int(auth.ReadOnly),
					"cmd/alice": int(auth.ReadWrite),
				},
			},
		},
	}

	got, err := BuildAuthHook(cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	opts := got.Options.(*auth.Options)
	user := opts.Ledger.Users["alice"]
	if len(user.ACL) != 2 {
		t.Fatalf("expected 2 ACL filters, got %d", len(user.ACL))
	}
	if user.ACL["sensors/#"] != auth.ReadOnly {
		t.Fatalf("sensors filter wrong access: %v", user.ACL["sensors/#"])
	}
	if user.ACL["cmd/alice"] != auth.ReadWrite {
		t.Fatalf("cmd filter wrong access: %v", user.ACL["cmd/alice"])
	}
}

func TestBuildAuthHook_ACLForUnknownUser(t *testing.T) {
	cfg := config.AuthConfig{
		Mode:  config.AuthModePassword,
		Users: []config.UserConfig{{Username: "alice", Password: "x"}},
		ACL: []config.ACLRuleEntry{
			{Username: "ghost", Filters: map[string]int{"#": 1}},
		},
	}
	_, err := BuildAuthHook(cfg)
	if err == nil || !strings.Contains(err.Error(), "ghost") {
		t.Fatalf("expected error mentioning ghost, got %v", err)
	}
}

func TestBuildAuthHook_ACLInvalidAccess(t *testing.T) {
	cfg := config.AuthConfig{
		Mode:  config.AuthModePassword,
		Users: []config.UserConfig{{Username: "alice", Password: "x"}},
		ACL: []config.ACLRuleEntry{
			{Username: "alice", Filters: map[string]int{"#": 9}},
		},
	}
	_, err := BuildAuthHook(cfg)
	if err == nil || !strings.Contains(err.Error(), "invalid access") {
		t.Fatalf("expected invalid access error, got %v", err)
	}
}

func TestBuildAuthHook_UnknownMode(t *testing.T) {
	_, err := BuildAuthHook(config.AuthConfig{Mode: "weird"})
	if err == nil {
		t.Fatal("expected error for unknown mode")
	}
}
