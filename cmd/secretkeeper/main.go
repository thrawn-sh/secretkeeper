// SPDX-License-Identifier: AGPL-3.0-or-later

// Command secretkeeper is an egress proxy for coding agents that injects
// credentials into outgoing requests, so the agent never sees them.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"code.shadowhunt.de/open-source/secretkeeper/internal/auth"
	"code.shadowhunt.de/open-source/secretkeeper/internal/config"
	"code.shadowhunt.de/open-source/secretkeeper/internal/logging"
	"code.shadowhunt.de/open-source/secretkeeper/internal/metrics"
	"code.shadowhunt.de/open-source/secretkeeper/internal/proxy"
	"code.shadowhunt.de/open-source/secretkeeper/internal/redact"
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
	if parseError := flags.Parse(arguments); parseError != nil {
		return 2
	}

	configuration, loadError := config.Load(*path, config.Options{})
	if loadError != nil {
		// No logger yet: the level and format come from the file.
		_, _ = fmt.Fprintln(standardError, loadError)
		return 1
	}
	// Secrets from the environment are loaded; drop them from the
	// environment so nothing inherits or reads them later. The copy the
	// kernel keeps (/proc/<pid>/environ) cannot be changed from here.
	for _, variable := range configuration.SecretEnvironment {
		_ = os.Unsetenv(variable)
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
	proxyHandler := proxy.New(logger, metricsRegistry, configuration, proxy.Options{})
	logLoaded(logger, configuration)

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
	limitedListener := proxy.NewLimitListener(proxyListener, proxy.ListenerLimits{
		Total: configuration.Listen.MaxConnections, PerSource: configuration.Listen.MaxConnectionsPerSource,
		Refused: reportRefused(logger, metricsRegistry, "proxy", configuration.Listen.MaxConnectionsPerSource),
	})
	metricsRegistry.Gauge("secretkeeper_open_connections", "Connections open on the proxy port.", limitedListener.Open)
	warnDescriptorLimit(logger, configuration.Listen.MaxConnections)
	serveErrors := make(chan error, 2)
	go func() { serveErrors <- proxyServer.Serve(limitedListener) }()

	var healthServer *http.Server
	if configuration.Listen.Health != "" {
		healthListener, healthListenError := listenConfiguration.Listen(stopContext, "tcp", configuration.Listen.Health)
		if healthListenError != nil {
			_ = logger.Log(logging.Lifecycle, slog.LevelError, "lifecycle.listen_failed", "cannot listen", slog.String("addr", configuration.Listen.Health))
			return 1
		}
		// Probes and a scraper: a few short requests. The limits keep a
		// client on the same network from holding the port open.
		healthServer = &http.Server{
			Handler:           healthHandler(logger, metricsRegistry, configuration.Listen),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       30 * time.Second,
			MaxHeaderBytes:    16 << 10,
			ErrorLog:          log.New(io.Discard, "", 0),
		}
		limitedHealthListener := proxy.NewLimitListener(healthListener, proxy.ListenerLimits{
			Total: healthConnections, PerSource: healthConnectionsPerSource,
			Refused: reportRefused(logger, metricsRegistry, "health", healthConnectionsPerSource),
		})
		go func() { serveErrors <- healthServer.Serve(limitedHealthListener) }()
	}
	_ = logger.Log(logging.Lifecycle, slog.LevelInfo, "lifecycle.started", "secretkeeper started",
		slog.String("version", version), slog.String("proxy", configuration.Listen.Proxy), slog.String("health", configuration.Listen.Health))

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
		case <-flushTicker.C:
			logger.FlushSuppressed()
		}
	}

	_ = logger.Log(logging.Lifecycle, slog.LevelInfo, "lifecycle.stopping", "no new connections, open requests may finish",
		slog.Int64("open_connections", limitedListener.Open()), slog.Int("shutdown_seconds", int(configuration.Listen.Shutdown/time.Second)))
	shutdownContext, cancel := context.WithTimeout(context.Background(), configuration.Listen.Shutdown)
	defer cancel()
	// Shutdown waits for plain requests; Close then cuts the streams that
	// are still open, and the handler closes tunnels and WebSockets and
	// waits until every request has written its access line.
	_ = proxyServer.Shutdown(shutdownContext)
	_ = proxyServer.Close()
	handlerContext, cancelHandlers := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelHandlers()
	_ = proxyHandler.Shutdown(handlerContext)
	if healthServer != nil {
		// Open to the end: probes and the scraper see the drain.
		_ = healthServer.Shutdown(handlerContext)
	}
	logger.FlushSuppressed()
	_ = logger.Log(logging.Lifecycle, slog.LevelInfo, "lifecycle.stopped", "secretkeeper stopped")
	return exitCode
}

// Limits of the health port, which serves probes and one scraper.
const (
	healthConnections          = 64
	healthConnectionsPerSource = 16
)

// reportRefused returns what a listener calls for a connection it reset
// because the source address holds its share already: a counter, and a
// security line that is summarized when it repeats.
func reportRefused(logger *logging.Logger, registry *metrics.Registry, listener string, limit int) func(netip.Addr) {
	return func(source netip.Addr) {
		registry.Increment("secretkeeper_connections_refused_total", "listener", listener)
		group := []slog.Attr{slog.String("reason", "connection_limit"), slog.String("listener", listener)}
		if logger.AllowDenial("connections|"+listener+"|"+source.String(), group, slog.String("source", source.String())) {
			_ = logger.Log(logging.Security, slog.LevelWarn, "security.connection_limit", "connection reset: too many from this source address",
				append(group, slog.String("source", source.String()), slog.Int("limit", limit))...)
		}
	}
}

// warnDescriptorLimit warns when the process may not open enough files for
// the connections it is to hold: a forwarded request needs one for the
// agent and one for the upstream.
func warnDescriptorLimit(logger *logging.Logger, connections int) {
	var limit syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit) != nil {
		return
	}
	if needed := uint64(connections)*2 + descriptorReserve; limit.Cur < needed { // #nosec G115 -- the loader keeps connections between 1 and 1000000
		_ = logger.Log(logging.Config, slog.LevelWarn, "config.warning", "listen.max_connections needs more open files than the process may have (ulimit -n)",
			slog.Uint64("needed", needed), slog.Uint64("limit", limit.Cur))
	}
}

// descriptorReserve is the number of files the process needs besides
// connections (listeners, log, DNS lookups).
const descriptorReserve = 64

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
	return logging.New(output, logging.Options{
		Text: format == "text", Level: global, ClassLevels: classes, Secrets: redact.NewSet(configuration.Secrets),
	}), nil
}

func logLoaded(logger *logging.Logger, configuration *config.Config) {
	for _, warning := range configuration.Warnings {
		_ = logger.Log(logging.Config, slog.LevelWarn, "config.warning", warning)
	}
	_ = logger.Log(logging.Config, slog.LevelInfo, "config.loaded", "configuration active",
		slog.Int("agents", len(configuration.Agents)),
		slog.Int("rules", len(configuration.Rules)), slog.Int("secrets", len(configuration.Secrets)))
}

func healthHandler(logger *logging.Logger, metricsRegistry *metrics.Registry, listen config.Listen) http.Handler {
	serveMux := http.NewServeMux()
	serveMux.HandleFunc("GET /healthz", func(responseWriter http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(responseWriter, "ok\n")
	})
	// Not ready while the audit log cannot be written: the proxy then
	// refuses every request (fail-closed).
	serveMux.HandleFunc("GET /readyz", func(responseWriter http.ResponseWriter, _ *http.Request) {
		if !logger.Healthy() {
			http.Error(responseWriter, "not ready", http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(responseWriter, "ready\n")
	})
	serveMux.HandleFunc("GET /metrics", func(responseWriter http.ResponseWriter, request *http.Request) {
		if reason := metricsDenial(request, listen); reason != "" {
			key := "metrics|" + remoteAddress(request) + "|" + reason
			if logger.AllowDenial(key, []slog.Attr{slog.String("reason", reason)}, slog.String("source", remoteAddress(request))) {
				_ = logger.Log(logging.Security, slog.LevelWarn, "security.metrics_denied", "metrics refused",
					slog.String("source", remoteAddress(request)), slog.String("reason", reason))
			}
			responseWriter.Header().Set("WWW-Authenticate", `Bearer realm="secretkeeper-metrics"`)
			http.Error(responseWriter, "metrics need a token from outside loopback", http.StatusUnauthorized)
			return
		}
		responseWriter.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = metricsRegistry.WriteTo(responseWriter)
	})
	return serveMux
}

// metricsDenial returns why a /metrics request is refused, or "".
// Loopback always gets metrics; anything else needs the metrics token
// as "Authorization: Bearer <token>". /healthz and /readyz stay open for
// probes: they show nothing but the state.
func metricsDenial(request *http.Request, listen config.Listen) string {
	if source, valid := proxy.SourceAddress(request.RemoteAddr); valid && source.IsLoopback() {
		return ""
	}
	authorization := request.Header.Get("Authorization")
	switch {
	case !listen.HasMetricsTokenHash:
		return "no_metrics_token"
	case authorization == "":
		return "missing_token"
	case !auth.BearerMatches(authorization, listen.MetricsTokenHash):
		return "bad_token"
	}
	return ""
}

// remoteAddress is the client IP of a request, without the port.
func remoteAddress(request *http.Request) string {
	if source, valid := proxy.SourceAddress(request.RemoteAddr); valid {
		return source.String()
	}
	return request.RemoteAddr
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
