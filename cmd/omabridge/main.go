// Command omabridge receives Alertmanager webhooks and forwards them as
// encrypted Web Push messages to OpenMobileAlerts devices.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/alexbarcelo/openmobilealerts-bridge/internal/config"
	"github.com/alexbarcelo/openmobilealerts-bridge/internal/devices"
	"github.com/alexbarcelo/openmobilealerts-bridge/internal/server"
	"github.com/alexbarcelo/openmobilealerts-bridge/internal/setup"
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
	flag.Usage = func() {
		out := flag.CommandLine.Output()
		fmt.Fprintf(out, "Usage:\n  omabridge [flags]      run the bridge\n  omabridge genkey       print a new VAPID key pair and exit\n  omabridge qr [flags]   print the setup QR code and link for the app and exit\n\nFlags:\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	cmd := flag.Arg(0)
	if cmd != "" {
		// Accept flags after the command too: omabridge qr --config x.
		if err := flag.CommandLine.Parse(flag.Args()[1:]); err != nil {
			return err
		}
		if flag.NArg() > 0 {
			flag.Usage()
			return fmt.Errorf("unexpected argument %q", flag.Arg(0))
		}
	}
	if *showVersion {
		fmt.Println(version)
		return nil
	}
	switch cmd {
	case "":
	case "genkey":
		return genkey()
	case "qr":
		return printQR(*configPath)
	default:
		flag.Usage()
		return fmt.Errorf("unknown command %q", cmd)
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
	keys, err := webpush.ParseVAPIDPrivateKey(cfg.VAPIDPrivateKey)
	if err != nil {
		return fmt.Errorf("vapid_private_key: %w", err)
	}
	reg, err := devices.New(cfg.Devices, cfg.RegistrationTTL, time.Now)
	if err != nil {
		return fmt.Errorf("devices: %w", err)
	}
	for _, msg := range cfg.Deprecations() {
		log.Warn("deprecated configuration: " + msg)
	}
	wd := watchdog.New(watchdog.Options{
		Interval:    cfg.Watchdog.Interval,
		Timeout:     cfg.Watchdog.Timeout,
		ForgetAfter: cfg.Watchdog.ForgetAfter,
		Disabled:    !cfg.Watchdog.IsEnabled(),
		Start:       time.Now(),
	})
	if !cfg.Watchdog.IsEnabled() {
		log.Info("watchdog monitoring is disabled: Alertmanager outages are not reported to devices")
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

	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		srv.Run(ctx)
	}()
	defer func() { stop(); <-runDone }()

	errCh := make(chan error, 1)
	go func() { errCh <- httpSrv.Serve(ln) }()
	nStatic, _ := reg.Counts()
	log.Info("omabridge listening", "version", version, "addr", ln.Addr().String(),
		"vapidPublicKey", keys.PublicKey(), "staticDevices", nStatic, "registrationTTL", cfg.RegistrationTTL,
		"watchdogTimeout", cfg.Watchdog.Timeout, "healthchecks", len(cfg.HealthChecks))
	if cfg.Setup.PrintQR() {
		// Raw stderr lines, outside slog: the QR code contains api_token
		// (see setup.qr) and would be unreadable inside a JSON log record.
		if err := setupQR(os.Stderr, cfg); err != nil {
			log.Warn("printing the setup QR code failed", "err", err)
		}
	}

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

// setupQR prints the setup QR code for cfg to w.
func setupQR(w io.Writer, cfg *config.Config) error {
	link := setup.URI(cfg.APIToken, cfg.Setup.ExternalURL, cfg.Setup.InternalURL)
	return setup.Print(w, link, cfg.Setup.ExternalURL != "" || cfg.Setup.InternalURL != "")
}

// printQR implements "omabridge qr": the setup QR code and the link as text.
func printQR(configPath string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	if err := setupQR(os.Stdout, cfg); err != nil {
		return err
	}
	fmt.Println(setup.URI(cfg.APIToken, cfg.Setup.ExternalURL, cfg.Setup.InternalURL))
	return nil
}

// genkey prints a new VAPID key pair: the private key as a config line, the
// public key as a comment.
func genkey() error {
	k, err := webpush.GenerateVAPIDKeys()
	if err != nil {
		return err
	}
	fmt.Printf("vapid_private_key: %s\n# public key: %s\n", k.PrivateKey(), k.PublicKey())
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
