package main

import (
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/cmohrb/fatcat-mqtt/internal/build"
	"github.com/cmohrb/fatcat-mqtt/internal/config"

	mqtt "github.com/mochi-mqtt/server/v2"
)

func main() {
	configPath := flag.String("config", "config.toml", "path to TOML config file")
	flag.Parse()

	if err := run(*configPath); err != nil {
		log.Fatalf("mqtt-broker: %v", err)
	}
}

func run(configPath string) error {
	cfg, err := config.LoadFromFile(configPath)
	if err != nil {
		return err
	}

	server := mqtt.New(buildServerOptions(cfg.Options))

	authHook, err := build.BuildAuthHook(cfg.Auth)
	if err != nil {
		return err
	}
	if err := server.AddHook(authHook.Hook, authHook.Options); err != nil {
		return err
	}

	for _, lc := range cfg.Listeners {
		listener, err := build.BuildListener(lc)
		if err != nil {
			return err
		}
		if err := server.AddListener(listener); err != nil {
			return err
		}
	}

	errs := make(chan error, 1)
	go func() {
		if err := server.Serve(); err != nil {
			errs <- err
		}
	}()

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigs:
		server.Log.Info("received signal, shutting down", "signal", sig.String())
	case err := <-errs:
		_ = server.Close()
		return err
	}

	return server.Close()
}

// buildServerOptions translates the config-level options into mochi-mqtt
// Options. Zero values from config keep mochi-mqtt's defaults.
func buildServerOptions(o config.OptionsConfig) *mqtt.Options {
	opts := &mqtt.Options{
		InlineClient: o.InlineClient,
		Capabilities: mqtt.NewDefaultServerCapabilities(),
	}
	if o.MinimumProtocolVersion != 0 {
		opts.Capabilities.MinimumProtocolVersion = o.MinimumProtocolVersion
	}
	if o.MaximumQos != 0 {
		opts.Capabilities.MaximumQos = o.MaximumQos
	}
	return opts
}
