package build

import (
	"fmt"

	"github.com/cmohrb/fatcat-mqtt/internal/config"

	mqtt "github.com/mochi-mqtt/server/v2"
	"github.com/mochi-mqtt/server/v2/hooks/auth"
)

// AuthHook bundles a mochi-mqtt hook with the config needed to register it.
type AuthHook struct {
	Hook    mqtt.Hook
	Options any
}

// BuildAuthHook returns the hook + options matching the configured auth mode.
// Anonymous → AllowHook. Password → Ledger hook keyed by username.
func BuildAuthHook(cfg config.AuthConfig) (AuthHook, error) {
	switch cfg.Mode {
	case config.AuthModeAnonymous:
		return AuthHook{Hook: new(auth.AllowHook), Options: nil}, nil
	case config.AuthModePassword:
		ledger, err := buildLedger(cfg)
		if err != nil {
			return AuthHook{}, err
		}
		return AuthHook{
			Hook:    new(auth.Hook),
			Options: &auth.Options{Ledger: ledger},
		}, nil
	default:
		return AuthHook{}, fmt.Errorf("unsupported auth mode %q", cfg.Mode)
	}
}

func buildLedger(cfg config.AuthConfig) (*auth.Ledger, error) {
	users := make(auth.Users, len(cfg.Users))
	for _, u := range cfg.Users {
		users[u.Username] = auth.UserRule{
			Username: auth.RString(u.Username),
			Password: auth.RString(u.Password),
		}
	}

	for idx, rule := range cfg.ACL {
		if rule.Username == "" {
			return nil, fmt.Errorf("acl[%d]: username is required", idx)
		}
		user, ok := users[rule.Username]
		if !ok {
			return nil, fmt.Errorf("acl[%d]: username %q is not declared in [[users]]", idx, rule.Username)
		}
		filters := make(auth.Filters, len(rule.Filters))
		for filter, access := range rule.Filters {
			if access < int(auth.Deny) || access > int(auth.ReadWrite) {
				return nil, fmt.Errorf("acl[%d]: filter %q has invalid access %d (use 0..3)", idx, filter, access)
			}
			filters[auth.RString(filter)] = auth.Access(access)
		}
		user.ACL = filters
		users[rule.Username] = user
	}

	return &auth.Ledger{
		Users: users,
		Auth:  auth.AuthRules{},
		ACL:   auth.ACLRules{},
	}, nil
}
