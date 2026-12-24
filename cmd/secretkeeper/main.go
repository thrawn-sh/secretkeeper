// SPDX-License-Identifier: AGPL-3.0-or-later

// Command secretkeeper is an egress proxy for coding agents that injects
// credentials into outgoing requests, so the agent never sees them.
package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/net/netutil"

	"code.shadowhunt.de/open-source/secretkeeper/internal/auth"
	"code.shadowhunt.de/open-source/secretkeeper/internal/config"
	"code.shadowhunt.de/open-source/secretkeeper/internal/logging"
	"code.shadowhunt.de/open-source/secretkeeper/internal/metrics"
	"code.shadowhunt.de/open-source/secretkeeper/internal/proxy"
)

// version is set at build time (-ldflags "-X main.version=...").
var version = "dev"

const usage = `usage: secretkeeper <command> [flags]

commands:
  serve   run the proxy (default config: $SECRETKEEPER_CONFIG or /etc/secretkeeper/config.yaml)
  check   validate a configuration and exit
  token   create an agent token and print it with its token_sha256
  health  query the readiness endpoint (for container health checks)
  version print the version

Run "secretkeeper <command> -h" for the flags of a command.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, usage)
		return 2
	}
	switch args[0] {
	case "-version", "--version", "version":
		_, _ = fmt.Fprintf(stdout, "secretkeeper %s\n", version)
		return 0
	case "token":
		return cmdToken(stdout, stderr)
	case "check":
		return cmdCheck(args[1:], stdout, stderr)
	case "serve":
		return cmdServe(args[1:], stderr)
	case "health":
		return cmdHealth(args[1:], stderr)
	case "-h", "--help", "help":
		_, _ = io.WriteString(stdout, usage)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "secretkeeper: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}

func defaultConfig() string {
	if p := os.Getenv("SECRETKEEPER_CONFIG"); p != "" {
		return p
	}
	return "/etc/secretkeeper/config.yaml"
}

func cmdToken(stdout, stderr io.Writer) int {
	tok, hash, err := auth.NewToken()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "secretkeeper: no randomness available")
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "token: %s\ntoken_sha256: %s\n", tok, hash)
	return 0
}

func cmdCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", defaultConfig(), "configuration file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := config.Load(*path, config.Options{})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	for _, w := range cfg.Warnings {
		_, _ = fmt.Fprintln(stdout, "warning:", w)
	}
	_, _ = fmt.Fprintf(stdout, "ok: %d agents, %d rules, %d secrets\n", len(cfg.Agents), len(cfg.Rules), len(cfg.Secrets))
	return 0
}

func cmdServe(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", defaultConfig(), "configuration file")
	poll := fs.Duration("poll", 2*time.Second, "interval to check the configuration and secret files for changes (0: only SIGHUP)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg, err := config.Load(*path, config.Options{})
	if err != nil {
		// No logger yet: the level and format come from the file.
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	logger, err := newLogger(cfg, os.Stdout)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "secretkeeper:", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var lc net.ListenConfig
	m := metrics.New()
	srv := proxy.New(logger, m, proxy.Options{})
	srv.Apply(cfg)
	logLoaded(logger, cfg, "start")

	ln, err := lc.Listen(ctx, "tcp", cfg.Listen.Proxy)
	if err != nil {
		_ = logger.Log(logging.Lifecycle, slog.LevelError, "lifecycle.listen_failed", "cannot listen", slog.String("addr", cfg.Listen.Proxy))
		return 1
	}
	proxyServer := &http.Server{
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    256 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	errc := make(chan error, 2)
	go func() { errc <- proxyServer.Serve(netutil.LimitListener(ln, 1024)) }()

	var healthServer *http.Server
	if cfg.Listen.Health != "" {
		hl, err := lc.Listen(ctx, "tcp", cfg.Listen.Health)
		if err != nil {
			_ = logger.Log(logging.Lifecycle, slog.LevelError, "lifecycle.listen_failed", "cannot listen", slog.String("addr", cfg.Listen.Health))
			return 1
		}
		healthServer = &http.Server{Handler: healthHandler(srv, m), ReadHeaderTimeout: 5 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
		go func() { errc <- healthServer.Serve(hl) }()
	}
	_ = logger.Log(logging.Lifecycle, slog.LevelInfo, "lifecycle.started", "secretkeeper started",
		slog.String("version", version), slog.String("proxy", cfg.Listen.Proxy), slog.String("health", cfg.Listen.Health))

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	r := &reloader{path: *path, log: logger, srv: srv, metrics: m, current: cfg, sum: fingerprint(cfg.Files)}

	var tick <-chan time.Time
	if *poll > 0 {
		t := time.NewTicker(*poll)
		defer t.Stop()
		tick = t.C
	}
	flush := time.NewTicker(10 * time.Second)
	defer flush.Stop()

	code := 0
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case err := <-errc:
			if !errors.Is(err, http.ErrServerClosed) {
				_ = logger.Log(logging.Lifecycle, slog.LevelError, "lifecycle.serve_failed", "server stopped unexpectedly")
				code = 1
			}
			break loop
		case <-hup:
			r.reload("sighup")
		case <-tick:
			if fingerprint(r.current.Files) != r.sum {
				r.reload("file_changed")
			}
		case <-flush.C:
			logger.FlushSuppressed()
		}
	}

	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = proxyServer.Shutdown(shutdown)
	if healthServer != nil {
		_ = healthServer.Shutdown(shutdown)
	}
	logger.FlushSuppressed()
	_ = logger.Log(logging.Lifecycle, slog.LevelInfo, "lifecycle.stopped", "secretkeeper stopped")
	return code
}

func newLogger(cfg *config.Config, out io.Writer) (*logging.Logger, error) {
	global, classes, err := logging.LevelsFromEnvironment(os.Getenv, cfg.Log.Level)
	if err != nil {
		return nil, err
	}
	format := os.Getenv("LOG_FORMAT")
	if format == "" {
		format = cfg.Log.Format
	}
	switch format {
	case "", "json", "text":
	default:
		return nil, fmt.Errorf("LOG_FORMAT must be json or text")
	}
	return logging.New(out, logging.Options{Text: format == "text", Level: global, ClassLevels: classes}), nil
}

func logLoaded(l *logging.Logger, cfg *config.Config, trigger string) {
	for _, w := range cfg.Warnings {
		_ = l.Log(logging.Config, slog.LevelWarn, "config.warning", w)
	}
	_ = l.Log(logging.Config, slog.LevelInfo, "config.loaded", "configuration active",
		slog.String("trigger", trigger), slog.Int("agents", len(cfg.Agents)),
		slog.Int("rules", len(cfg.Rules)), slog.Int("secrets", len(cfg.Secrets)))
}

type reloader struct {
	path    string
	log     *logging.Logger
	srv     *proxy.Server
	metrics *metrics.Registry
	current *config.Config
	sum     [32]byte
}

// reload loads the configuration again; a bad one is rejected and the
// active one stays.
func (r *reloader) reload(trigger string) {
	cfg, err := config.Load(r.path, config.Options{})
	if err != nil {
		// Remember the failed state, so it is not retried every poll.
		r.sum = fingerprint(r.current.Files)
		var ce *config.Error
		problems := []string{"configuration could not be loaded"}
		if errors.As(err, &ce) {
			problems = ce.Problems
		}
		r.metrics.Increment("secretkeeper_config_reloads_total", "result", "rejected")
		_ = r.log.Log(logging.Config, slog.LevelWarn, "config.rejected", "new configuration rejected, previous one stays active",
			slog.String("trigger", trigger), slog.Any("problems", problems))
		return
	}
	r.srv.Apply(cfg)
	r.current = cfg
	r.sum = fingerprint(cfg.Files)
	r.metrics.Increment("secretkeeper_config_reloads_total", "result", "loaded")
	logLoaded(r.log, cfg, trigger)
}

// fingerprint hashes the contents of the files (config, secrets, CAs).
func fingerprint(files []string) [32]byte {
	h := sha256.New()
	for _, f := range files {
		_, _ = io.WriteString(h, f+"\x00")
		if data, err := os.ReadFile(f); err == nil { // #nosec G304 -- files named in the operator's config
			_, _ = h.Write(data)
			clear(data)
		} else {
			_, _ = io.WriteString(h, "\x00missing")
		}
		_, _ = io.WriteString(h, "\x00")
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func healthHandler(srv *proxy.Server, m *metrics.Registry) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !srv.Ready() {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, "ready\n")
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = m.WriteTo(w)
	})
	return mux
}

// cmdHealth asks the readiness endpoint; the image has no shell or curl.
func cmdHealth(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("health", flag.ContinueOnError)
	fs.SetOutput(stderr)
	addr := fs.String("addr", "127.0.0.1:9090", "health listen address")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+*addr+"/readyz", nil)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "secretkeeper: invalid address")
		return 2
	}
	client := &http.Client{Transport: &http.Transport{Proxy: nil}}
	res, err := client.Do(req)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "secretkeeper: not reachable")
		return 1
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		_, _ = fmt.Fprintf(stderr, "secretkeeper: not ready (%d)\n", res.StatusCode)
		return 1
	}
	return 0
}
