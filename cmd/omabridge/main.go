// Command omabridge receives Alertmanager webhooks and forwards them as
// encrypted Web Push messages to OpenMobileAlerts devices.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/alexbarcelo/openmobilealerts-bridge/internal/config"
	"github.com/alexbarcelo/openmobilealerts-bridge/internal/devices"
	"github.com/alexbarcelo/openmobilealerts-bridge/internal/server"
	"github.com/alexbarcelo/openmobilealerts-bridge/internal/watchdog"
	"github.com/alexbarcelo/openmobilealerts-bridge/internal/webpush"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "omabridge:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		configPath  = flag.String("config", "/etc/omabridge/omabridge.yml", "path to the YAML configuration file")
		logLevel    = flag.String("log-level", "info", "log level: debug, info, warn, error")
		logFormat   = flag.String("log-format", "text", "log format: text or json")
		showVersion = flag.Bool("version", false, "print the version and exit")
	)
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return nil
	}

	log, err := newLogger(*logLevel, *logFormat)
	if err != nil {
		return err
	}
	slog.SetDefault(log)

	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return fmt.Errorf("create state_dir: %w", err)
	}

	keys, created, err := webpush.LoadOrCreateVAPIDKeys(filepath.Join(cfg.StateDir, "vapid.json"))
	if err != nil {
		return fmt.Errorf("VAPID keys: %w", err)
	}
	if created {
		log.Info("generated new VAPID key pair", "publicKey", keys.PublicKey())
	}

	reg, err := devices.New(filepath.Join(cfg.StateDir, "devices.json"), cfg.Devices, log)
	if err != nil {
		return fmt.Errorf("devices: %w", err)
	}
	nStatic, nDynamic := reg.Counts()

	wd, err := watchdog.Open(filepath.Join(cfg.StateDir, "watchdog.json"), cfg.Watchdog.ForgetAfter)
	if err != nil {
		return fmt.Errorf("watchdog state: %w", err)
	}
	if !cfg.WebhookAuthEnabled() {
		log.Warn("webhook authentication is disabled: anyone who can reach /webhook can notify every device; set webhook_token or webhook_basic_auth")
	}

	// Bind first, so a busy port fails before any device is pinged.
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}

	srv := server.New(cfg, reg, wd, webpush.NewSender(keys, cfg.VAPIDSubject), keys.PublicKey(), log)
	defer srv.Close()
	httpSrv := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	hbDone := make(chan struct{})
	go func() {
		defer close(hbDone)
		srv.RunHeartbeats(ctx)
	}()
	defer func() { stop(); <-hbDone }()

	errCh := make(chan error, 1)
	go func() { errCh <- httpSrv.Serve(ln) }()
	log.Info("omabridge listening", "version", version, "addr", ln.Addr().String(),
		"staticDevices", nStatic, "dynamicDevices", nDynamic)

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		log.Warn("graceful shutdown incomplete", "err", err)
	}
	return nil
}

func newLogger(level, format string) (*slog.Logger, error) {
	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(level)); err != nil {
		return nil, fmt.Errorf("invalid -log-level %q", level)
	}
	opts := &slog.HandlerOptions{Level: lvl}
	switch strings.ToLower(format) {
	case "text":
		return slog.New(slog.NewTextHandler(os.Stderr, opts)), nil
	case "json":
		return slog.New(slog.NewJSONHandler(os.Stderr, opts)), nil
	}
	return nil, fmt.Errorf("invalid -log-format %q", format)
}
