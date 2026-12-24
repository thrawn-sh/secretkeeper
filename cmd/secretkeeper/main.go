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

func run(arguments []string, standardOutput, standardError io.Writer) int {
	if len(arguments) == 0 {
		_, _ = io.WriteString(standardError, usage)
		return 2
	}
	switch arguments[0] {
	case "-version", "--version", "version":
		_, _ = fmt.Fprintf(standardOutput, "secretkeeper %s\n", version)
		return 0
	case "token":
		return commandToken(standardOutput, standardError)
	case "check":
		return commandCheck(arguments[1:], standardOutput, standardError)
	case "serve":
		return commandServe(arguments[1:], standardError)
	case "health":
		return commandHealth(arguments[1:], standardError)
	case "-h", "--help", "help":
		_, _ = io.WriteString(standardOutput, usage)
		return 0
	default:
		_, _ = fmt.Fprintf(standardError, "secretkeeper: unknown command %q\n\n%s", arguments[0], usage)
		return 2
	}
}

func defaultConfigurationPath() string {
	if path := os.Getenv("SECRETKEEPER_CONFIG"); path != "" {
		return path
	}
	return "/etc/secretkeeper/config.yaml"
}

func commandToken(standardOutput, standardError io.Writer) int {
	token, hash, tokenError := auth.NewToken()
	if tokenError != nil {
		_, _ = fmt.Fprintln(standardError, "secretkeeper: no randomness available")
		return 1
	}
	_, _ = fmt.Fprintf(standardOutput, "token: %s\ntoken_sha256: %s\n", token, hash)
	return 0
}

func commandCheck(arguments []string, standardOutput, standardError io.Writer) int {
	flags := flag.NewFlagSet("check", flag.ContinueOnError)
	flags.SetOutput(standardError)
	path := flags.String("config", defaultConfigurationPath(), "configuration file")
	if parseError := flags.Parse(arguments); parseError != nil {
		return 2
	}
	configuration, loadError := config.Load(*path, config.Options{})
	if loadError != nil {
		_, _ = fmt.Fprintln(standardError, loadError)
		return 1
	}
	for _, warning := range configuration.Warnings {
		_, _ = fmt.Fprintln(standardOutput, "warning:", warning)
	}
	_, _ = fmt.Fprintf(standardOutput, "ok: %d agents, %d rules, %d secrets\n",
		len(configuration.Agents), len(configuration.Rules), len(configuration.Secrets))
	return 0
}

func commandServe(arguments []string, standardError io.Writer) int {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	flags.SetOutput(standardError)
	path := flags.String("config", defaultConfigurationPath(), "configuration file")
	pollInterval := flags.Duration("poll", 2*time.Second, "interval to check the configuration and secret files for changes (0: only SIGHUP)")
	if parseError := flags.Parse(arguments); parseError != nil {
		return 2
	}

	configuration, loadError := config.Load(*path, config.Options{})
	if loadError != nil {
		// No logger yet: the level and format come from the file.
		_, _ = fmt.Fprintln(standardError, loadError)
		return 1
	}
	logger, loggerError := newLogger(configuration, os.Stdout)
	if loggerError != nil {
		_, _ = fmt.Fprintln(standardError, "secretkeeper:", loggerError)
		return 1
	}
	stopContext, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var listenConfiguration net.ListenConfig
	metricsRegistry := metrics.New()
	proxyHandler := proxy.New(logger, metricsRegistry, proxy.Options{})
	proxyHandler.Apply(configuration)
	logLoaded(logger, configuration, "start")

	proxyListener, listenError := listenConfiguration.Listen(stopContext, "tcp", configuration.Listen.Proxy)
	if listenError != nil {
		_ = logger.Log(logging.Lifecycle, slog.LevelError, "lifecycle.listen_failed", "cannot listen", slog.String("addr", configuration.Listen.Proxy))
		return 1
	}
	proxyServer := &http.Server{
		Handler:           proxyHandler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    256 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	serveErrors := make(chan error, 2)
	go func() { serveErrors <- proxyServer.Serve(netutil.LimitListener(proxyListener, 1024)) }()

	var healthServer *http.Server
	if configuration.Listen.Health != "" {
		healthListener, healthListenError := listenConfiguration.Listen(stopContext, "tcp", configuration.Listen.Health)
		if healthListenError != nil {
			_ = logger.Log(logging.Lifecycle, slog.LevelError, "lifecycle.listen_failed", "cannot listen", slog.String("addr", configuration.Listen.Health))
			return 1
		}
		healthServer = &http.Server{
			Handler:           healthHandler(proxyHandler, metricsRegistry),
			ReadHeaderTimeout: 5 * time.Second,
			ErrorLog:          log.New(io.Discard, "", 0),
		}
		go func() { serveErrors <- healthServer.Serve(healthListener) }()
	}
	_ = logger.Log(logging.Lifecycle, slog.LevelInfo, "lifecycle.started", "secretkeeper started",
		slog.String("version", version), slog.String("proxy", configuration.Listen.Proxy), slog.String("health", configuration.Listen.Health))

	hangupSignals := make(chan os.Signal, 1)
	signal.Notify(hangupSignals, syscall.SIGHUP)
	defer signal.Stop(hangupSignals)
	configurationReloader := &reloader{
		path:             *path,
		logger:           logger,
		proxyHandler:     proxyHandler,
		metricsRegistry:  metricsRegistry,
		current:          configuration,
		filesFingerprint: fingerprint(configuration.Files),
	}

	var pollTicks <-chan time.Time
	if *pollInterval > 0 {
		pollTicker := time.NewTicker(*pollInterval)
		defer pollTicker.Stop()
		pollTicks = pollTicker.C
	}
	flushTicker := time.NewTicker(10 * time.Second)
	defer flushTicker.Stop()

	exitCode := 0
eventLoop:
	for {
		select {
		case <-stopContext.Done():
			break eventLoop
		case serveError := <-serveErrors:
			if !errors.Is(serveError, http.ErrServerClosed) {
				_ = logger.Log(logging.Lifecycle, slog.LevelError, "lifecycle.serve_failed", "server stopped unexpectedly")
				exitCode = 1
			}
			break eventLoop
		case <-hangupSignals:
			configurationReloader.reload("sighup")
		case <-pollTicks:
			if fingerprint(configurationReloader.current.Files) != configurationReloader.filesFingerprint {
				configurationReloader.reload("file_changed")
			}
		case <-flushTicker.C:
			logger.FlushSuppressed()
		}
	}

	shutdownContext, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = proxyServer.Shutdown(shutdownContext)
	if healthServer != nil {
		_ = healthServer.Shutdown(shutdownContext)
	}
	logger.FlushSuppressed()
	_ = logger.Log(logging.Lifecycle, slog.LevelInfo, "lifecycle.stopped", "secretkeeper stopped")
	return exitCode
}

func newLogger(configuration *config.Config, output io.Writer) (*logging.Logger, error) {
	global, classes, levelError := logging.LevelsFromEnvironment(os.Getenv, configuration.Log.Level)
	if levelError != nil {
		return nil, levelError
	}
	format := os.Getenv("LOG_FORMAT")
	if format == "" {
		format = configuration.Log.Format
	}
	switch format {
	case "", "json", "text":
	default:
		return nil, fmt.Errorf("LOG_FORMAT must be json or text")
	}
	return logging.New(output, logging.Options{Text: format == "text", Level: global, ClassLevels: classes}), nil
}

func logLoaded(logger *logging.Logger, configuration *config.Config, trigger string) {
	for _, warning := range configuration.Warnings {
		_ = logger.Log(logging.Config, slog.LevelWarn, "config.warning", warning)
	}
	_ = logger.Log(logging.Config, slog.LevelInfo, "config.loaded", "configuration active",
		slog.String("trigger", trigger), slog.Int("agents", len(configuration.Agents)),
		slog.Int("rules", len(configuration.Rules)), slog.Int("secrets", len(configuration.Secrets)))
}

type reloader struct {
	path             string
	logger           *logging.Logger
	proxyHandler     *proxy.Server
	metricsRegistry  *metrics.Registry
	current          *config.Config
	filesFingerprint [32]byte
}

// reload loads the configuration again; a bad one is rejected and the
// active one stays.
func (configurationReloader *reloader) reload(trigger string) {
	configuration, loadError := config.Load(configurationReloader.path, config.Options{})
	if loadError != nil {
		// Remember the failed state, so it is not retried every poll.
		configurationReloader.filesFingerprint = fingerprint(configurationReloader.current.Files)
		var configurationError *config.Error
		problems := []string{"configuration could not be loaded"}
		if errors.As(loadError, &configurationError) {
			problems = configurationError.Problems
		}
		configurationReloader.metricsRegistry.Increment("secretkeeper_config_reloads_total", "result", "rejected")
		_ = configurationReloader.logger.Log(logging.Config, slog.LevelWarn, "config.rejected", "new configuration rejected, previous one stays active",
			slog.String("trigger", trigger), slog.Any("problems", problems))
		return
	}
	configurationReloader.proxyHandler.Apply(configuration)
	configurationReloader.current = configuration
	configurationReloader.filesFingerprint = fingerprint(configuration.Files)
	configurationReloader.metricsRegistry.Increment("secretkeeper_config_reloads_total", "result", "loaded")
	logLoaded(configurationReloader.logger, configuration, trigger)
}

// fingerprint hashes the contents of the files (config, secrets, CAs).
func fingerprint(files []string) [32]byte {
	hasher := sha256.New()
	for _, file := range files {
		_, _ = io.WriteString(hasher, file+"\x00")
		if data, readError := os.ReadFile(file); readError == nil { // #nosec G304 -- files named in the operator's config
			_, _ = hasher.Write(data)
			clear(data)
		} else {
			_, _ = io.WriteString(hasher, "\x00missing")
		}
		_, _ = io.WriteString(hasher, "\x00")
	}
	var sum [32]byte
	copy(sum[:], hasher.Sum(nil))
	return sum
}

func healthHandler(proxyHandler *proxy.Server, metricsRegistry *metrics.Registry) http.Handler {
	serveMux := http.NewServeMux()
	serveMux.HandleFunc("GET /healthz", func(responseWriter http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(responseWriter, "ok\n")
	})
	serveMux.HandleFunc("GET /readyz", func(responseWriter http.ResponseWriter, _ *http.Request) {
		if !proxyHandler.Ready() {
			http.Error(responseWriter, "not ready", http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(responseWriter, "ready\n")
	})
	serveMux.HandleFunc("GET /metrics", func(responseWriter http.ResponseWriter, _ *http.Request) {
		responseWriter.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = metricsRegistry.WriteTo(responseWriter)
	})
	return serveMux
}

// commandHealth asks the readiness endpoint; the image has no shell or curl.
func commandHealth(arguments []string, standardError io.Writer) int {
	flags := flag.NewFlagSet("health", flag.ContinueOnError)
	flags.SetOutput(standardError)
	address := flags.String("addr", "127.0.0.1:9090", "health listen address")
	if parseError := flags.Parse(arguments); parseError != nil {
		return 2
	}
	requestContext, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	request, requestError := http.NewRequestWithContext(requestContext, http.MethodGet, "http://"+*address+"/readyz", nil)
	if requestError != nil {
		_, _ = fmt.Fprintln(standardError, "secretkeeper: invalid address")
		return 2
	}
	client := &http.Client{Transport: &http.Transport{Proxy: nil}}
	response, responseError := client.Do(request)
	if responseError != nil {
		_, _ = fmt.Fprintln(standardError, "secretkeeper: not reachable")
		return 1
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = fmt.Fprintf(standardError, "secretkeeper: not ready (%d)\n", response.StatusCode)
		return 1
	}
	return 0
}
