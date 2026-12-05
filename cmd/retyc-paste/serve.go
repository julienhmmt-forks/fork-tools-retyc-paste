package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/retyc/retyc-paste/internal/config"
	"github.com/retyc/retyc-paste/internal/metrics"
	"github.com/retyc/retyc-paste/internal/paste"
	"github.com/retyc/retyc-paste/internal/server"
	"github.com/retyc/retyc-paste/internal/store"
	"github.com/retyc/retyc-paste/internal/store/local"
	"github.com/retyc/retyc-paste/internal/store/s3"
	"github.com/retyc/retyc-paste/web"
)

const shutdownTimeout = 15 * time.Second

func loadConfig(name, synopsis string, args []string, stderr io.Writer) (*config.Config, error) {
	fs := newFlagSet(name, synopsis, stderr)
	loader := config.NewLoader(fs)
	if err := parseFlags(fs, args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return nil, fmt.Errorf("%w: unexpected argument %q", errUsage, fs.Arg(0))
	}
	return loader.Load(os.Getenv)
}

func newLogger(cfg *config.Config, w io.Writer) *slog.Logger {
	opts := &slog.HandlerOptions{Level: cfg.LogLevel}
	if cfg.LogFormat == "json" {
		return slog.New(slog.NewJSONHandler(w, opts))
	}
	return slog.New(slog.NewTextHandler(w, opts))
}

func openStore(cfg *config.Config) (store.Store, error) {
	switch cfg.Storage {
	case "s3":
		return s3.New(s3.Config{
			Endpoint:     cfg.S3.Endpoint,
			Region:       cfg.S3.Region,
			Bucket:       cfg.S3.Bucket,
			Prefix:       cfg.S3.Prefix,
			AccessKey:    cfg.S3.AccessKey,
			SecretKey:    cfg.S3.SecretKey,
			UsePathStyle: cfg.S3.UsePathStyle,
			Insecure:     cfg.S3.Insecure,
		})
	default:
		return local.New(cfg.DataDir)
	}
}

// warnConfig logs the settings that are fine for development but unsafe in
// production.
func warnConfig(cfg *config.Config, log *slog.Logger) {
	if cfg.PublicURL == nil {
		log.Warn("PUBLIC_URL is not set: share URLs returned by the API are built from the request Host " +
			"(or X-Forwarded-Host from a trusted proxy), which clients control; set RETYC_PASTE_PUBLIC_URL in production")
	}
	if cfg.Storage == "s3" && cfg.S3.Insecure {
		log.Warn("S3_INSECURE is set: S3 TLS certificates are not verified, the storage connection can be intercepted")
	}
}

func cmdServe(ctx context.Context, args []string, stderr io.Writer) error {
	cfg, err := loadConfig("serve", "serve [flags]", args, stderr)
	if err != nil {
		return err
	}
	log := newLogger(cfg, stderr)
	warnConfig(cfg, log)
	st, err := openStore(cfg)
	if err != nil {
		return err
	}
	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	err = st.Ping(pingCtx)
	cancel()
	if err != nil {
		return fmt.Errorf("storage not reachable: %w", err)
	}
	var m *metrics.Metrics // only when the private listener serves them
	if cfg.MetricsListen != "" {
		m = metrics.New(metrics.Options{Version: version, Storage: cfg.Storage, MaxSize: cfg.MaxSize})
	}
	svc := paste.NewService(m.InstrumentStore(st), cfg, log)
	svc.SetMetrics(m)
	dist, err := fs.Sub(web.Dist, "dist")
	if err != nil {
		return fmt.Errorf("frontend: %w", err)
	}
	srv, err := server.New(svc, server.Options{Version: version, Logger: log, Static: dist, Metrics: m})
	if err != nil {
		return err
	}

	httpSrv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	ln, err := new(net.ListenConfig).Listen(ctx, "tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	var metricsSrv *http.Server
	var metricsLn net.Listener
	if cfg.MetricsListen != "" {
		metricsSrv = &http.Server{
			Addr:              cfg.MetricsListen,
			Handler:           srv.MetricsHandler(),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    16 << 10,
			ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		}
		if metricsLn, err = new(net.ListenConfig).Listen(ctx, "tcp", cfg.MetricsListen); err != nil {
			_ = ln.Close()
			return fmt.Errorf("listen metrics: %w", err)
		}
	}

	purgeCtx, stopPurge := context.WithCancel(ctx)
	defer stopPurge()
	go svc.RunPurger(purgeCtx, cfg.PurgeInterval)

	public := "(derived from requests)"
	if cfg.PublicURL != nil {
		public = cfg.PublicURL.String()
	}
	metricsAddr := "off"
	if metricsLn != nil {
		metricsAddr = metricsLn.Addr().String()
	}
	log.Info("retyc-paste listening", "addr", ln.Addr().String(), "metrics_addr", metricsAddr, "public_url", public,
		"storage", cfg.Storage, "version", version, "mcp", cfg.MCPEnabled, "server_encryption", cfg.AllowServerEncryption)

	errc := make(chan error, 1)
	go func() { errc <- httpSrv.Serve(ln) }()
	metricsErrc := make(chan error, 1)
	if metricsSrv != nil {
		go func() { metricsErrc <- metricsSrv.Serve(metricsLn) }()
	}
	select {
	case err := <-errc:
		if metricsSrv != nil {
			_ = metricsSrv.Close()
		}
		return fmt.Errorf("serve: %w", err)
	case err := <-metricsErrc:
		_ = httpSrv.Close()
		return fmt.Errorf("serve metrics: %w", err)
	case <-ctx.Done():
	}
	// Fail readiness first so load balancers stop sending traffic, then drain
	// the public listener; the private one stays up until the end so probes
	// keep getting an answer.
	log.Info("shutting down")
	srv.Drain()
	shutCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	shutErr := httpSrv.Shutdown(shutCtx)
	if metricsSrv != nil {
		if err := metricsSrv.Shutdown(shutCtx); err != nil && shutErr == nil {
			shutErr = err
		}
		if err := <-metricsErrc; err != nil && !errors.Is(err, http.ErrServerClosed) && shutErr == nil {
			shutErr = err
		}
	}
	if shutErr != nil {
		return fmt.Errorf("shutdown: %w", shutErr)
	}
	if err := <-errc; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve: %w", err)
	}
	return nil
}

func cmdPurge(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	cfg, err := loadConfig("purge", "purge [flags]", args, stderr)
	if err != nil {
		return err
	}
	st, err := openStore(cfg)
	if err != nil {
		return err
	}
	svc := paste.NewService(st, cfg, newLogger(cfg, stderr))
	start := time.Now()
	n, err := svc.Purge(ctx)
	if err != nil {
		return fmt.Errorf("purge: %w (removed %d before the error)", err, n)
	}
	fmt.Fprintf(stdout, "purged %d expired paste(s) in %s\n", n, time.Since(start).Round(time.Millisecond))
	return nil
}
