package config

import (
	"errors"
	"fmt"
	"os"

	"github.com/BurntSushi/toml"
)

const (
	AuthModeAnonymous = "anonymous"
	AuthModePassword  = "password"
)

// Config is the root configuration for the broker.
type Config struct {
	Listeners []ListenerConfig `toml:"listeners"`
	Auth      AuthConfig       `toml:"auth"`
	Options   OptionsConfig    `toml:"options"`
}

// ListenerConfig describes a single network listener.
type ListenerConfig struct {
	ID        string     `toml:"id"`
	Address   string     `toml:"address"`
	Websocket bool       `toml:"websocket"`
	TLS       *TLSConfig `toml:"tls"`
}

// TLSConfig describes the TLS material for a listener.
// If set, CertFile and KeyFile are required.
// ClientCAFile + RequireClientCert enables mutual TLS.
type TLSConfig struct {
	CertFile          string `toml:"cert_file"`
	KeyFile           string `toml:"key_file"`
	ClientCAFile      string `toml:"client_ca_file"`
	RequireClientCert bool   `toml:"require_client_cert"`
}

// AuthConfig configures broker authentication.
type AuthConfig struct {
	Mode  string         `toml:"mode"`
	Users []UserConfig   `toml:"users"`
	ACL   []ACLRuleEntry `toml:"acl"`
}

// UserConfig is a single username/password entry.
type UserConfig struct {
	Username string `toml:"username"`
	Password string `toml:"password"`
}

// ACLRuleEntry maps a user to topic filter permissions.
// Filter values: 0=deny, 1=read-only, 2=write-only, 3=read-write
// (matches mochi-mqtt's auth.Access constants).
type ACLRuleEntry struct {
	Username string         `toml:"username"`
	Filters  map[string]int `toml:"filters"`
}

// OptionsConfig exposes a subset of mochi-mqtt capabilities.
// Zero values mean "use mochi default".
type OptionsConfig struct {
	MinimumProtocolVersion byte `toml:"minimum_protocol_version"`
	MaximumQos             byte `toml:"maximum_qos"`
	InlineClient           bool `toml:"inline_client"`
}

// LoadFromFile reads and validates a TOML config file.
func LoadFromFile(path string) (*Config, error) {
	var cfg Config
	if _, err := toml.DecodeFile(path, &cfg); err != nil {
		return nil, fmt.Errorf("decode config %q: %w", path, err)
	}
	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("invalid config %q: %w", path, err)
	}
	return &cfg, nil
}

func (c *Config) validate() error {
	if len(c.Listeners) == 0 {
		return errors.New("at least one listener must be configured")
	}
	seenIDs := make(map[string]struct{}, len(c.Listeners))
	for idx, l := range c.Listeners {
		if l.ID == "" {
			return fmt.Errorf("listener[%d]: id is required", idx)
		}
		if _, dup := seenIDs[l.ID]; dup {
			return fmt.Errorf("listener[%d]: duplicate id %q", idx, l.ID)
		}
		seenIDs[l.ID] = struct{}{}
		if l.Address == "" {
			return fmt.Errorf("listener %q: address is required", l.ID)
		}
		if l.TLS != nil {
			if err := validateTLS(l.ID, l.TLS); err != nil {
				return err
			}
		}
	}

	switch c.Auth.Mode {
	case AuthModeAnonymous:
		// ok
	case AuthModePassword:
		if len(c.Auth.Users) == 0 {
			return errors.New("auth.mode = \"password\" requires at least one user")
		}
		for idx, u := range c.Auth.Users {
			if u.Username == "" {
				return fmt.Errorf("auth.users[%d]: username is required", idx)
			}
		}
	case "":
		return errors.New("auth.mode is required (\"anonymous\" or \"password\")")
	default:
		return fmt.Errorf("auth.mode %q is not supported (use \"anonymous\" or \"password\")", c.Auth.Mode)
	}

	return nil
}

func validateTLS(listenerID string, t *TLSConfig) error {
	if t.CertFile == "" || t.KeyFile == "" {
		return fmt.Errorf("listener %q: tls requires cert_file and key_file", listenerID)
	}
	if err := fileMustExist(listenerID, "cert_file", t.CertFile); err != nil {
		return err
	}
	if err := fileMustExist(listenerID, "key_file", t.KeyFile); err != nil {
		return err
	}
	if t.RequireClientCert && t.ClientCAFile == "" {
		return fmt.Errorf("listener %q: require_client_cert needs client_ca_file", listenerID)
	}
	if t.ClientCAFile != "" {
		if err := fileMustExist(listenerID, "client_ca_file", t.ClientCAFile); err != nil {
			return err
		}
	}
	return nil
}

func fileMustExist(listenerID, field, path string) error {
	if _, err := os.Stat(path); err != nil {
		return fmt.Errorf("listener %q: %s %q not accessible: %w", listenerID, field, path, err)
	}
	return nil
}
