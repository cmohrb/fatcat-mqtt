package build

import (
	"fmt"

	"github.com/cmohrb/fatcat-mqtt/internal/config"

	"github.com/mochi-mqtt/server/v2/listeners"
)

// BuildListener creates either a TCP or Websocket listener with optional TLS.
func BuildListener(cfg config.ListenerConfig) (listeners.Listener, error) {
	tlsCfg, err := BuildTLSConfig(cfg.TLS)
	if err != nil {
		return nil, fmt.Errorf("listener %q: %w", cfg.ID, err)
	}

	lc := listeners.Config{
		ID:        cfg.ID,
		Address:   cfg.Address,
		TLSConfig: tlsCfg,
	}

	if cfg.Websocket {
		return listeners.NewWebsocket(lc), nil
	}
	return listeners.NewTCP(lc), nil
}
