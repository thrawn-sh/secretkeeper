// SPDX-License-Identifier: AGPL-3.0-or-later

// Package config loads and validates the secretkeeper configuration and
// matches requests against its rules.
package config

import (
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/textproto"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"code.shadowhunt.de/open-source/secretkeeper/internal/hostmatch"
	"code.shadowhunt.de/open-source/secretkeeper/internal/secret"
	"code.shadowhunt.de/open-source/secretkeeper/internal/target"
)

// Options changes how files referenced by the configuration are read.
type Options struct {
	// LoadSecret reads a secret file; nil means secret.Load.
	LoadSecret func(name, path string) (*secret.Value, error)
	// LookupEnvironment reads environment variables for "env:" secrets;
	// nil means os.LookupEnv.
	LookupEnvironment func(variable string) (string, bool)
	// ReadFile reads other files (ca_file); nil means os.ReadFile.
	ReadFile func(path string) ([]byte, error)
}

// Error lists every problem found in a configuration.
type Error struct {
	Problems []string
}

func (configurationError *Error) Error() string {
	return "invalid configuration:\n  " + strings.Join(configurationError.Problems, "\n  ")
}

// Load reads and validates a configuration file. Relative paths in the
// file are relative to its directory.
func Load(file string, options Options) (*Config, error) {
	data, readError := os.ReadFile(file) // #nosec G304 -- operator-supplied config path
	if readError != nil {
		return nil, &Error{Problems: []string{"cannot read configuration file: " + describePathError(readError)}}
	}
	return Parse(data, filepath.Dir(file), options)
}

func describePathError(pathError error) string {
	switch {
	case errors.Is(pathError, os.ErrNotExist):
		return "file does not exist"
	case errors.Is(pathError, os.ErrPermission):
		return "file not readable"
	default:
		return "read failed"
	}
}

// Parse validates configuration data.
func Parse(data []byte, baseDirectory string, options Options) (*Config, error) {
	if options.LoadSecret == nil {
		options.LoadSecret = secret.Load
	}
	if options.ReadFile == nil {
		options.ReadFile = os.ReadFile
	}
	if options.LookupEnvironment == nil {
		options.LookupEnvironment = os.LookupEnv
	}
	var raw rawConfig
	if decodeError := decodeStrict(data, &raw); decodeError != nil {
		return nil, &Error{Problems: strings.Split(decodeError.Error(), "\n")}
	}
	configurationLoader := &loader{
		options:       options,
		baseDirectory: baseDirectory,
		configuration: &Config{agentsByName: map[string]*Agent{}},
		secrets:       map[string]*secret.Value{},
	}
	configurationLoader.load(&raw)
	if len(configurationLoader.problems) > 0 {
		return nil, &Error{Problems: configurationLoader.problems}
	}
	return configurationLoader.configuration, nil
}

type loader struct {
	options       Options
	baseDirectory string
	configuration *Config
	problems      []string
	secrets       map[string]*secret.Value // by secret name, lookup only
}

func (loader *loader) addProblem(where, format string, arguments ...any) {
	message := fmt.Sprintf(format, arguments...)
	if where != "" {
		message = where + ": " + message
	}
	loader.problems = append(loader.problems, message)
}

func (loader *loader) addWarning(where, format string, arguments ...any) {
	loader.configuration.Warnings = append(loader.configuration.Warnings, where+": "+fmt.Sprintf(format, arguments...))
}

func (loader *loader) resolvePath(filePath string) string {
	if filepath.IsAbs(filePath) {
		return filePath
	}
	return filepath.Join(loader.baseDirectory, filePath)
}

// checkMetricsToken refuses a metrics token that is also an agent token:
// that agent could read the metrics.
func (loader *loader) checkMetricsToken() {
	if !loader.configuration.Listen.HasMetricsTokenHash {
		return
	}
	for _, agent := range loader.configuration.Agents {
		if agent.TokenHash == loader.configuration.Listen.MetricsTokenHash {
			loader.addProblem("listen.metrics_token_sha256", "same token as agent %s", agent.Name)
		}
	}
}

func validName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for index, character := range name {
		allowed := character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' ||
			character >= '0' && character <= '9' ||
			(index > 0 && (character == '-' || character == '_' || character == '.'))
		if !allowed {
			return false
		}
	}
	return true
}

func (loader *loader) load(raw *rawConfig) {
	if raw.Version != 1 {
		loader.addProblem("version", "must be 1")
	}
	loader.configuration.Listen = Listen{Proxy: ":8080", Health: ":9090"}
	if raw.Listen.Proxy != nil {
		loader.configuration.Listen.Proxy = *raw.Listen.Proxy
		if *raw.Listen.Proxy == "" {
			loader.addProblem("listen.proxy", "must not be empty")
		}
	}
	if raw.Listen.Health != nil {
		loader.configuration.Listen.Health = *raw.Listen.Health
	}
	if raw.Listen.MetricsTokenSHA256 != "" {
		hash, decodeError := hex.DecodeString(raw.Listen.MetricsTokenSHA256)
		if decodeError != nil || len(hash) != 32 {
			loader.addProblem("listen.metrics_token_sha256", "must be 64 hex digits (secretkeeper token prints it)")
		} else {
			copy(loader.configuration.Listen.MetricsTokenHash[:], hash)
			loader.configuration.Listen.HasMetricsTokenHash = true
		}
	}
	loader.loadListenLimits(&raw.Listen)
	switch raw.Log.Level {
	case "", "error", "warn", "info", "debug":
	default:
		loader.addProblem("log.level", "must be error, warn, info or debug")
	}
	switch raw.Log.Format {
	case "", "json", "text":
	default:
		loader.addProblem("log.format", "must be json or text")
	}
	loader.configuration.Log = Log(raw.Log)

	loader.loadAgents(raw.Agents)
	loader.checkMetricsToken()
	loader.checkSourceShare()
	loader.loadEgress(raw.Egress)

	if len(raw.Services) == 0 {
		loader.addProblem("services", "no services defined")
	}
	seenServices := map[string]bool{}
	for index := range raw.Services {
		service := &raw.Services[index]
		where := fmt.Sprintf("services[%d]", index)
		if !validName(service.Name) {
			loader.addProblem(where, "name missing or invalid (letters, digits, - _ .)")
			continue
		}
		where += " (" + service.Name + ")"
		if seenServices[service.Name] {
			loader.addProblem(where, "duplicate service name")
			continue
		}
		seenServices[service.Name] = true
		loader.loadService(where, service)
	}
	loader.checkConflicts()
	loader.checkShadows()
	loader.checkNarrowerRules()
	loader.checkEgressServiceHosts()
	loader.checkSources()

	secretNames := make([]string, 0, len(loader.secrets))
	for secretName := range loader.secrets {
		secretNames = append(secretNames, secretName)
	}
	slices.Sort(secretNames)
	for _, secretName := range secretNames {
		loader.configuration.Secrets = append(loader.configuration.Secrets, loader.secrets[secretName])
	}
}

// loadListenLimits reads the connection limits, the shutdown time and the
// idle times of the proxy port.
func (loader *loader) loadListenLimits(raw *rawListen) {
	listen := &loader.configuration.Listen
	listen.MaxConnections = DefaultMaxConnections
	if raw.MaxConnections != nil {
		listen.MaxConnections = *raw.MaxConnections
		if listen.MaxConnections < 1 || listen.MaxConnections > maximumConnections {
			loader.addProblem("listen.max_connections", "must be between 1 and %d", maximumConnections)
			listen.MaxConnections = DefaultMaxConnections
		}
	}
	listen.MaxConnectionsPerSource = max(listen.MaxConnections/sourceShare, 1)
	if raw.MaxConnectionsPerSource != nil {
		listen.MaxConnectionsPerSource = *raw.MaxConnectionsPerSource
		if listen.MaxConnectionsPerSource < 1 || listen.MaxConnectionsPerSource > listen.MaxConnections {
			loader.addProblem("listen.max_connections_per_source", "must be between 1 and max_connections (%d)", listen.MaxConnections)
		}
	}
	listen.Shutdown = DefaultShutdownSeconds * time.Second
	if raw.ShutdownSeconds != nil {
		listen.Shutdown = time.Duration(*raw.ShutdownSeconds) * time.Second
		if *raw.ShutdownSeconds < 0 || *raw.ShutdownSeconds > maximumShutdownSeconds {
			loader.addProblem("listen.shutdown_seconds", "must be between 0 and %d", maximumShutdownSeconds)
		}
	}
	listen.ResponseIdle = loader.idleTime("listen.response_idle_seconds", raw.ResponseIdleSeconds, DefaultResponseIdleSeconds)
	listen.TunnelIdle = loader.idleTime("listen.tunnel_idle_seconds", raw.TunnelIdleSeconds, DefaultTunnelIdleSeconds)
}

// idleTime reads one of the idle times of the listen block. None can be
// switched off: what is silent for good would hold its slot for good.
func (loader *loader) idleTime(where string, seconds *int, defaultSeconds int) time.Duration {
	if seconds == nil {
		return time.Duration(defaultSeconds) * time.Second
	}
	if *seconds < 1 || *seconds > maximumIdleSeconds {
		loader.addProblem(where, "must be between 1 and %d", maximumIdleSeconds)
		return time.Duration(defaultSeconds) * time.Second
	}
	return time.Duration(*seconds) * time.Second
}

// checkSourceShare warns when agents may have more requests open than one
// source address may have connections: inbound is HTTP/1.1, so each open
// request needs a connection of its own.
func (loader *loader) checkSourceShare() {
	limit := loader.configuration.Listen.MaxConnectionsPerSource
	affected, highest := 0, 0
	for _, agent := range loader.configuration.Agents {
		if agent.MaxConcurrentRequests > limit {
			affected++
			highest = max(highest, agent.MaxConcurrentRequests)
		}
	}
	if affected > 0 {
		loader.addWarning("listen.max_connections_per_source", "%d is below max_concurrent_requests of %d agents (highest %d): "+
			"from one source address an agent cannot have more requests open than connections", limit, affected, highest)
	}
}

func (loader *loader) loadAgents(rawAgents map[string]rawAgent) {
	if len(rawAgents) == 0 {
		loader.addProblem("agents", "no agents defined")
	}
	agentNames := make([]string, 0, len(rawAgents))
	for agentName := range rawAgents {
		agentNames = append(agentNames, agentName)
	}
	slices.Sort(agentNames)
	agentByHash := map[[32]byte]string{}
	for _, agentName := range agentNames {
		rawAgent := rawAgents[agentName]
		where := "agents." + agentName
		if !validName(agentName) {
			loader.addProblem(where, "invalid agent name")
			continue
		}
		agent := &Agent{Name: agentName, MaxConcurrentRequests: DefaultMaxConcurrentRequests, MaxRequestsPerMinute: DefaultMaxRequestsPerMinute}
		if rawAgent.MaxConcurrentRequests != nil {
			agent.MaxConcurrentRequests = *rawAgent.MaxConcurrentRequests
			if agent.MaxConcurrentRequests < 1 || agent.MaxConcurrentRequests > maximumConcurrentRequests {
				loader.addProblem(where, "max_concurrent_requests must be between 1 and %d", maximumConcurrentRequests)
			}
		}
		if rawAgent.MaxRequestsPerMinute != nil {
			agent.MaxRequestsPerMinute = *rawAgent.MaxRequestsPerMinute
			if agent.MaxRequestsPerMinute < 1 || agent.MaxRequestsPerMinute > maximumRequestsPerMinute {
				loader.addProblem(where, "max_requests_per_minute must be between 1 and %d", maximumRequestsPerMinute)
			}
		}
		hash, decodeError := hex.DecodeString(rawAgent.TokenSHA256)
		if decodeError != nil || len(hash) != 32 {
			loader.addProblem(where, "token_sha256 must be 64 hex digits (secretkeeper token prints it)")
		} else {
			copy(agent.TokenHash[:], hash)
			if otherAgent, duplicate := agentByHash[agent.TokenHash]; duplicate {
				loader.addProblem(where, "same token as agent %s", otherAgent)
			}
			agentByHash[agent.TokenHash] = agentName
		}
		for _, source := range rawAgent.Sources {
			prefix, parseError := parsePrefix(source)
			if parseError != nil {
				loader.addProblem(where, "source %q: not an IP address or CIDR", source)
				continue
			}
			agent.Sources = append(agent.Sources, prefix)
		}
		loader.configuration.Agents = append(loader.configuration.Agents, agent)
		loader.configuration.agentsByName[agentName] = agent
	}
}

func parsePrefix(text string) (netip.Prefix, error) {
	if strings.Contains(text, "/") {
		prefix, parseError := netip.ParsePrefix(text)
		if parseError != nil {
			return netip.Prefix{}, parseError
		}
		return prefix.Masked(), nil
	}
	address, parseError := netip.ParseAddr(text)
	if parseError != nil {
		return netip.Prefix{}, parseError
	}
	return netip.PrefixFrom(address, address.BitLen()), nil
}

func (loader *loader) loadEgress(rawEgress *rawEgress) {
	if rawEgress == nil {
		return
	}
	switch rawEgress.Default {
	case "", "deny":
	case "allow":
		loader.configuration.Egress.DefaultAllow = true
	default:
		loader.addProblem("egress.default", "must be deny or allow")
	}
	parseList := func(list []string, field string) []HostPort {
		var hostPorts []HostPort
		for _, entry := range list {
			hostPort, parseError := parseHostPort(entry, 443)
			if parseError != nil {
				loader.addProblem(field, "%q: %v", entry, parseError)
				continue
			}
			hostPorts = append(hostPorts, hostPort)
		}
		return hostPorts
	}
	loader.configuration.Egress.Allow = parseList(rawEgress.Allow, "egress.allow")
	loader.configuration.Egress.Deny = parseList(rawEgress.Deny, "egress.deny")
	if !loader.configuration.Egress.DefaultAllow && len(rawEgress.Deny) > 0 {
		loader.addWarning("egress.deny", "has no effect with default: deny")
	}
	// Lists of single agents: what one agent needs is not open to the others.
	agentNames := make([]string, 0, len(rawEgress.Agents))
	for agentName := range rawEgress.Agents {
		agentNames = append(agentNames, agentName)
	}
	slices.Sort(agentNames)
	for _, agentName := range agentNames {
		where := "egress.agents." + agentName
		if loader.configuration.agentsByName[agentName] == nil {
			loader.addProblem(where, "unknown agent")
			continue
		}
		own := rawEgress.Agents[agentName]
		lists := AgentEgress{Allow: parseList(own.Allow, where+".allow"), Deny: parseList(own.Deny, where+".deny")}
		switch {
		case len(own.Allow) == 0 && len(own.Deny) == 0:
			loader.addProblem(where, "needs allow or deny")
		case !loader.configuration.Egress.DefaultAllow && len(own.Deny) > 0:
			loader.addWarning(where+".deny", "has no effect with default: deny")
		case loader.configuration.Egress.DefaultAllow && len(own.Allow) > 0:
			loader.addWarning(where+".allow", "has no effect with default: allow")
		}
		if loader.configuration.Egress.Agents == nil {
			loader.configuration.Egress.Agents = map[string]AgentEgress{}
		}
		loader.configuration.Egress.Agents[agentName] = lists
	}
	if loader.configuration.Egress.DefaultAllow {
		loader.addWarning("egress.default", "allow lets the agent open TLS tunnels to any public host not denied; "+
			"only host and port are visible (exfiltration, domain fronting). Prefer default: deny with an allow list")
	}
}

// parseHostPort parses "host", "host:port" or "[v6]:port".
func parseHostPort(text string, defaultPort int) (HostPort, error) {
	host, port := text, defaultPort
	if colon := strings.LastIndex(text, ":"); colon >= 0 && (!strings.HasPrefix(text, "[") || strings.HasSuffix(text[:colon], "]")) {
		parsedPort, valid := target.ParsePort(text[colon+1:])
		if !valid {
			return HostPort{}, errors.New("invalid port")
		}
		host, port = text[:colon], parsedPort
	}
	pattern, parseError := hostmatch.Parse(host)
	if parseError != nil {
		return HostPort{}, parseError
	}
	return HostPort{Host: pattern, Port: port}, nil
}

// parseTarget parses "scheme://host:port".
func parseTarget(text string) (Target, error) {
	scheme, rest, hasSeparator := strings.Cut(text, "://")
	if !hasSeparator {
		return Target{}, errors.New("must be scheme://host:port")
	}
	switch scheme {
	case "https", "http", "wss", "ws":
	default:
		return Target{}, errors.New("scheme must be https, http, wss or ws")
	}
	rest = strings.TrimSuffix(rest, "/")
	if strings.ContainsAny(rest, "/?#@") {
		return Target{}, errors.New("must be scheme://host:port, without path or user")
	}
	if !strings.Contains(rest, ":") || strings.HasSuffix(rest, "]") {
		return Target{}, errors.New("port is required")
	}
	hostPort, parseError := parseHostPort(rest, 0)
	if parseError != nil {
		return Target{}, parseError
	}
	return Target{Scheme: scheme, Host: hostPort.Host, Port: hostPort.Port}, nil
}

// effective holds a rule's fields after inheritance.
type effective struct {
	agents             *[]string
	target             *string
	targets            *[]string
	inject             *[]rawInject
	privateCIDRs       *[]string
	caFile             *string
	rewriteResponses   *bool
	logPath            *string
	broadSecret        *bool
	allowEncodedSlash  *bool
	forwardCredentials *[]string
	webSocket          *bool
}

func inherit(service, rule *rawCommon) effective {
	result := effective{
		agents:             service.Agents,
		target:             service.Target,
		targets:            service.Targets,
		inject:             service.Inject,
		privateCIDRs:       service.PrivateCIDRs,
		caFile:             service.CAFile,
		rewriteResponses:   service.RewriteResponses,
		logPath:            service.LogPath,
		broadSecret:        service.BroadSecret,
		allowEncodedSlash:  service.AllowEncodedSlash,
		forwardCredentials: service.ForwardCredentials,
		webSocket:          service.WebSocket,
	}
	if rule == nil {
		return result
	}
	if rule.Agents != nil {
		result.agents = rule.Agents
	}
	if rule.Target != nil || rule.Targets != nil {
		result.target, result.targets = rule.Target, rule.Targets
	}
	if rule.Inject != nil {
		result.inject = rule.Inject
	}
	if rule.PrivateCIDRs != nil {
		result.privateCIDRs = rule.PrivateCIDRs
	}
	if rule.CAFile != nil {
		result.caFile = rule.CAFile
	}
	if rule.RewriteResponses != nil {
		result.rewriteResponses = rule.RewriteResponses
	}
	if rule.LogPath != nil {
		result.logPath = rule.LogPath
	}
	if rule.BroadSecret != nil {
		result.broadSecret = rule.BroadSecret
	}
	if rule.AllowEncodedSlash != nil {
		result.allowEncodedSlash = rule.AllowEncodedSlash
	}
	if rule.ForwardCredentials != nil {
		result.forwardCredentials = rule.ForwardCredentials
	}
	if rule.WebSocket != nil {
		result.webSocket = rule.WebSocket
	}
	return result
}

func (loader *loader) loadService(where string, service *rawService) {
	if service.Target != nil && service.Targets != nil {
		loader.addProblem(where, "use target or targets, not both")
	}
	// Secrets of the service, by placeholder key ("" for {secret}).
	serviceSecrets := map[string]*secret.Value{}
	allowShort := service.AllowShortSecret != nil && *service.AllowShortSecret
	switch {
	case service.Secret != nil && service.Secrets != nil:
		loader.addProblem(where, "use secret or secrets, not both")
	case service.Secret != nil:
		loader.loadSecret(where, service.Name, *service.Secret, serviceSecrets, "", allowShort)
	case service.Secrets != nil:
		secretKeys := make([]string, 0, len(service.Secrets))
		for secretKey := range service.Secrets {
			secretKeys = append(secretKeys, secretKey)
		}
		slices.Sort(secretKeys)
		for _, secretKey := range secretKeys {
			if !validName(secretKey) || strings.Contains(secretKey, ".") {
				loader.addProblem(where, "secret key %q invalid", secretKey)
				continue
			}
			loader.loadSecret(where, service.Name+"."+secretKey, service.Secrets[secretKey], serviceSecrets, secretKey, allowShort)
		}
	}
	usedSecretKeys := map[string]bool{}

	hasGrant := service.Methods != nil || service.Paths != nil || service.Git != nil
	switch {
	case service.Rules != nil && hasGrant:
		loader.addProblem(where, "has rules and its own methods/paths/git; use one form")
		return
	case service.Rules == nil && !hasGrant:
		loader.addProblem(where, "service without grant: add rules, or methods and paths, or git (allow all only with methods: [\"*\"] and paths: [/])")
		return
	case service.Rules != nil && len(*service.Rules) == 0:
		loader.addProblem(where, "service without grant: rules is empty")
		return
	}

	if service.Rules == nil {
		loader.addRule(where, service.Name, service.Name, &service.rawCommon, inherit(&service.rawCommon, nil), serviceSecrets, usedSecretKeys)
	} else {
		seenRules := map[string]bool{}
		for index := range *service.Rules {
			rule := &(*service.Rules)[index]
			ruleWhere := fmt.Sprintf("%s rules[%d]", where, index)
			if !validName(rule.Name) {
				loader.addProblem(ruleWhere, "name missing or invalid")
				continue
			}
			ruleWhere += " (" + rule.Name + ")"
			if seenRules[rule.Name] {
				loader.addProblem(ruleWhere, "duplicate rule name")
				continue
			}
			seenRules[rule.Name] = true
			if rule.Target != nil && rule.Targets != nil {
				loader.addProblem(ruleWhere, "use target or targets, not both")
			}
			loader.addRule(ruleWhere, service.Name, service.Name+"/"+rule.Name, rule, inherit(&service.rawCommon, rule), serviceSecrets, usedSecretKeys)
		}
	}
	secretKeys := make([]string, 0, len(serviceSecrets))
	for secretKey := range serviceSecrets {
		secretKeys = append(secretKeys, secretKey)
	}
	slices.Sort(secretKeys)
	for _, secretKey := range secretKeys {
		if !usedSecretKeys[secretKey] {
			loader.addWarning(where, "secret %s is not used by any inject", serviceSecrets[secretKey].Name())
		}
	}
}

func (loader *loader) loadSecret(where, name, secretPath string, into map[string]*secret.Value, key string, allowShort bool) {
	if secretPath == "" {
		loader.addProblem(where, "secret path is empty")
		return
	}
	var value *secret.Value
	var loadError error
	if variable, isEnvironment := strings.CutPrefix(secretPath, environmentPrefix); isEnvironment {
		if !isEnvironmentVariableName(variable) {
			loader.addProblem(where, "secret %s: invalid environment variable name %q", name, variable)
			return
		}
		value, loadError = secret.FromEnvironment(name, variable, loader.options.LookupEnvironment)
		if loadError == nil && !slices.Contains(loader.configuration.SecretEnvironment, variable) {
			loader.configuration.SecretEnvironment = append(loader.configuration.SecretEnvironment, variable)
		}
	} else {
		value, loadError = loader.options.LoadSecret(name, loader.resolvePath(secretPath))
	}
	if loadError != nil {
		loader.addProblem(where, "%v", loadError)
		return
	}
	if value.Length() < secret.MinimumLength {
		// The messages name the limit, not the length of the value.
		if allowShort {
			loader.addWarning(where, "secret %s is shorter than %d bytes (allow_short_secret): a value that can be guessed can be confirmed through the redaction marker, and unrelated text may be masked", name, secret.MinimumLength)
		} else {
			loader.addProblem(where, "secret %s is shorter than %d bytes: a value that can be guessed can be confirmed through the redaction marker; use a random value of at least that length, or accept it with allow_short_secret: true on the service", name, secret.MinimumLength)
		}
	}
	if _, duplicate := loader.secrets[name]; duplicate {
		// service "a.b" with secret and service "a" with secrets {b: …}
		loader.addProblem(where, "secret name %s is used twice; rename a service", name)
		return
	}
	into[key] = value
	loader.secrets[name] = value
}

// environmentPrefix marks a secret read from an environment variable
// instead of a file ("env:NAME"); a file of that name is written "./env:…".
const environmentPrefix = "env:"

// isEnvironmentVariableName accepts POSIX names: letters, digits and
// underscores, not starting with a digit.
func isEnvironmentVariableName(text string) bool {
	if text == "" || (text[0] >= '0' && text[0] <= '9') {
		return false
	}
	for index := 0; index < len(text); index++ {
		character := text[index]
		if character != '_' && (character < 'A' || character > 'Z') && (character < 'a' || character > 'z') && (character < '0' || character > '9') {
			return false
		}
	}
	return true
}

var deniedHeaders = map[string]bool{
	"Host": true, "Content-Length": true, "Transfer-Encoding": true, "Connection": true,
	"Upgrade": true, "Te": true, "Trailer": true, "Keep-Alive": true, "Forwarded": true,
}

func isValidToken(text string) bool {
	if text == "" {
		return false
	}
	for index := 0; index < len(text); index++ {
		if !isTokenCharacter(text[index]) {
			return false
		}
	}
	return true
}

func (loader *loader) addRule(where, service, ruleID string, own *rawCommon, inherited effective, secrets map[string]*secret.Value, usedSecretKeys map[string]bool) {
	rule := &Rule{ID: ruleID, Service: service, agentSet: map[string]bool{}, RewriteResponses: true}

	// agents
	if inherited.agents == nil || len(*inherited.agents) == 0 {
		loader.addProblem(where, "no agents (set agents on the service or rule)")
	} else {
		for _, agentName := range *inherited.agents {
			if loader.configuration.agentsByName[agentName] == nil {
				loader.addProblem(where, "unknown agent %q", agentName)
				continue
			}
			if !rule.agentSet[agentName] {
				rule.agentSet[agentName] = true
				rule.Agents = append(rule.Agents, agentName)
			}
		}
		slices.Sort(rule.Agents)
	}

	// targets
	var targetTexts []string
	switch {
	case inherited.target != nil:
		targetTexts = []string{*inherited.target}
	case inherited.targets != nil:
		targetTexts = *inherited.targets
	}
	if len(targetTexts) == 0 {
		loader.addProblem(where, "no target (set target or targets on the service or rule)")
	}
	broad := false
	plain := false
	socketTarget := ""
	for _, targetText := range targetTexts {
		ruleTarget, parseError := parseTarget(targetText)
		if parseError != nil {
			loader.addProblem(where, "target %q: %v", targetText, parseError)
			continue
		}
		if ruleTarget.Host.Kind() == hostmatch.Many {
			broad = true
		}
		if schemeClass(ruleTarget.Scheme) == "plain" {
			plain = true
		}
		if socketTarget == "" && (ruleTarget.Scheme == "wss" || ruleTarget.Scheme == "ws") {
			socketTarget = targetText
		}
		rule.Targets = append(rule.Targets, ruleTarget)
	}

	// inject
	if inherited.inject != nil {
		loader.compileInject(where, *inherited.inject, secrets, usedSecretKeys, rule)
	}
	if rule.UsesSecret() && plain {
		loader.addProblem(where, "secret over http/ws is not allowed; use https/wss targets")
	}
	if inherited.broadSecret != nil {
		rule.BroadSecret = *inherited.broadSecret
	}
	if rule.UsesSecret() && broad && !rule.BroadSecret {
		loader.addProblem(where, "\"**\" target with a secret needs broad_secret: true")
	}

	// private_cidrs
	if inherited.privateCIDRs != nil {
		for _, cidr := range *inherited.privateCIDRs {
			prefix, parseError := parsePrefix(cidr)
			if parseError != nil {
				loader.addProblem(where, "private_cidrs %q: not an IP address or CIDR", cidr)
				continue
			}
			rule.PrivateCIDRs = append(rule.PrivateCIDRs, prefix)
		}
	}

	// ca_file
	if inherited.caFile != nil {
		data, readError := loader.options.ReadFile(loader.resolvePath(*inherited.caFile))
		if readError != nil {
			loader.addProblem(where, "ca_file: %s", describePathError(readError))
		} else {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(data) {
				loader.addProblem(where, "ca_file: no PEM certificates found")
			}
			rule.RootCAs = pool
		}
	}

	if inherited.rewriteResponses != nil {
		rule.RewriteResponses = *inherited.rewriteResponses
	}
	if inherited.logPath != nil {
		switch *inherited.logPath {
		case "full":
		case "prefix":
			rule.LogPathPrefix = true
		default:
			loader.addProblem(where, "log_path must be full or prefix")
		}
	}

	if inherited.allowEncodedSlash != nil {
		rule.AllowEncodedSlash = *inherited.allowEncodedSlash
	}
	if inherited.forwardCredentials != nil {
		loader.compileForwardCredentials(where, *inherited.forwardCredentials, rule)
	}

	// websocket: a target that is only good for WebSockets on a rule that
	// refuses them would fail at the first request instead of here.
	if inherited.webSocket != nil {
		rule.WebSocket = *inherited.webSocket
	}
	if socketTarget != "" && !rule.WebSocket {
		loader.addProblem(where, "target %q: a wss or ws target needs websocket: true", socketTarget)
	}

	// grants (never inherited)
	loader.compileGrants(where, own, rule)

	loader.configuration.Rules = append(loader.configuration.Rules, rule)
}

func (loader *loader) compileInject(where string, list []rawInject, secrets map[string]*secret.Value, usedSecretKeys map[string]bool, rule *Rule) {
	seenHeader := map[string]bool{}
	seenQuery := map[string]bool{}
	seenSubprotocol := false
	for index, rawEntry := range list {
		entryWhere := fmt.Sprintf("%s inject[%d]", where, index)
		kinds := 0
		if rawEntry.Header != "" {
			kinds++
		}
		if rawEntry.Query != "" {
			kinds++
		}
		if rawEntry.WebSocketSubprotocol != nil {
			kinds++
		}
		if rawEntry.Basic != nil {
			kinds++
		}
		if kinds != 1 {
			loader.addProblem(entryWhere, "needs exactly one of header, query, ws_subprotocol, basic")
			continue
		}
		var injection Inject
		var templateError error
		switch {
		case rawEntry.Header != "":
			name := textproto.CanonicalMIMEHeaderKey(rawEntry.Header)
			switch {
			case !isValidToken(rawEntry.Header):
				loader.addProblem(entryWhere, "invalid header name")
				continue
			case deniedHeaders[name] || strings.HasPrefix(name, "Proxy-") || strings.HasPrefix(name, "X-Forwarded-"):
				loader.addProblem(entryWhere, "header %s cannot be injected", name)
				continue
			case rawEntry.Value == nil:
				loader.addProblem(entryWhere, "header needs a value")
				continue
			}
			injection = Inject{Kind: InjectHeader, Name: name}
			injection.Value, templateError = loader.template(*rawEntry.Value, secrets, usedSecretKeys)
			if seenHeader[name] {
				loader.addProblem(entryWhere, "header %s injected twice", name)
			}
			seenHeader[name] = true
		case rawEntry.Query != "":
			if rawEntry.Value == nil {
				loader.addProblem(entryWhere, "query needs a value")
				continue
			}
			if strings.ContainsAny(rawEntry.Query, "&=#?% ") || target.HasControlCharacter(rawEntry.Query) {
				loader.addProblem(entryWhere, "invalid query parameter name")
				continue
			}
			injection = Inject{Kind: InjectQuery, Name: rawEntry.Query}
			injection.Value, templateError = loader.template(*rawEntry.Value, secrets, usedSecretKeys)
			lowerName := strings.ToLower(rawEntry.Query)
			if seenQuery[lowerName] {
				loader.addProblem(entryWhere, "query parameter %s injected twice", rawEntry.Query)
			}
			seenQuery[lowerName] = true
		case rawEntry.WebSocketSubprotocol != nil:
			if rawEntry.Value != nil {
				loader.addProblem(entryWhere, "ws_subprotocol takes its value directly, not value")
			}
			injection = Inject{Kind: InjectWebSocketSubprotocol, Name: "Sec-Websocket-Protocol"}
			injection.Value, templateError = loader.template(*rawEntry.WebSocketSubprotocol, secrets, usedSecretKeys)
			if seenSubprotocol || seenHeader[injection.Name] {
				loader.addProblem(entryWhere, "Sec-WebSocket-Protocol injected twice")
			}
			seenSubprotocol = true
		case rawEntry.Basic != nil:
			if rawEntry.Value != nil {
				loader.addProblem(entryWhere, "basic takes user and password, not value")
			}
			if rawEntry.Basic.User == nil || rawEntry.Basic.Password == nil {
				loader.addProblem(entryWhere, "basic needs user and password (user may be \"\")")
				continue
			}
			injection = Inject{Kind: InjectBasic, Name: "Authorization"}
			injection.User, templateError = loader.template(*rawEntry.Basic.User, secrets, usedSecretKeys)
			if templateError == nil {
				if strings.Contains(*rawEntry.Basic.User, ":") {
					templateError = errors.New("basic user must not contain \":\"")
				} else {
					injection.Value, templateError = loader.template(*rawEntry.Basic.Password, secrets, usedSecretKeys)
				}
			}
			if seenHeader[injection.Name] {
				loader.addProblem(entryWhere, "Authorization injected twice")
			}
			seenHeader[injection.Name] = true
		}
		if templateError != nil {
			loader.addProblem(entryWhere, "%v", templateError)
			continue
		}
		rule.Inject = append(rule.Inject, injection)
	}
	seenSecrets := map[string]bool{}
	for _, injection := range rule.Inject {
		for _, usedSecret := range append(injection.Value.Secrets(), injection.User.Secrets()...) {
			if !seenSecrets[usedSecret.Name()] {
				seenSecrets[usedSecret.Name()] = true
				rule.Secrets = append(rule.Secrets, usedSecret)
			}
		}
	}
	slices.SortFunc(rule.Secrets, func(first, second *secret.Value) int {
		return strings.Compare(first.Name(), second.Name())
	})
}

// compileForwardCredentials reads forward_credentials: request header
// names, "?name" for a query parameter, and Set-Cookie for the cookies of
// the upstream.
func (loader *loader) compileForwardCredentials(where string, list []string, rule *Rule) {
	for _, entry := range list {
		if parameter, isQuery := strings.CutPrefix(entry, "?"); isQuery {
			name := strings.ToLower(parameter)
			switch {
			case parameter == "" || strings.ContainsAny(parameter, "&=#?% ") || target.HasControlCharacter(parameter):
				loader.addProblem(where, "forward_credentials %q: invalid query parameter name", entry)
			case slices.Contains(rule.ForwardCredentials.Query, name):
				loader.addProblem(where, "forward_credentials %q: listed twice", entry)
			default:
				rule.ForwardCredentials.Query = append(rule.ForwardCredentials.Query, name)
			}
			continue
		}
		name := textproto.CanonicalMIMEHeaderKey(entry)
		switch {
		case !isValidToken(entry):
			loader.addProblem(where, "forward_credentials %q: not a header name (query parameters are written \"?name\")", entry)
		case name == "Set-Cookie":
			if rule.ForwardCredentials.SetCookie {
				loader.addProblem(where, "forward_credentials %q: listed twice", entry)
			}
			rule.ForwardCredentials.SetCookie = true
		case strings.HasPrefix(name, "Proxy-"):
			loader.addProblem(where, "forward_credentials %q: Proxy-* headers are never forwarded", entry)
		case slices.Contains(rule.ForwardCredentials.Headers, name):
			loader.addProblem(where, "forward_credentials %q: listed twice", entry)
		default:
			rule.ForwardCredentials.Headers = append(rule.ForwardCredentials.Headers, name)
		}
	}
}

// template parses "{secret}" and "{secret.key}" placeholders.
func (loader *loader) template(text string, secrets map[string]*secret.Value, usedSecretKeys map[string]bool) (Template, error) {
	if target.HasControlCharacter(text) {
		return Template{}, errors.New("value contains control characters")
	}
	var template Template
	rest := text
	for {
		start := strings.Index(rest, "{secret")
		if start < 0 {
			if rest != "" {
				template.Parts = append(template.Parts, TemplatePart{Literal: rest})
			}
			return template, nil
		}
		if start > 0 {
			template.Parts = append(template.Parts, TemplatePart{Literal: rest[:start]})
		}
		end := strings.IndexByte(rest[start:], '}')
		if end < 0 {
			return Template{}, errors.New("unterminated {secret placeholder")
		}
		placeholder := rest[start+1 : start+end] // "secret" or "secret.key"
		key, hasKey := strings.CutPrefix(placeholder, "secret.")
		if !hasKey {
			if placeholder != "secret" {
				return Template{}, fmt.Errorf("unknown placeholder {%s}", placeholder)
			}
			key = ""
		}
		value := secrets[key]
		if value == nil {
			if key == "" {
				return Template{}, errors.New("{secret} needs secret: on the service")
			}
			return Template{}, fmt.Errorf("{secret.%s} needs secrets: {%s: …} on the service", key, key)
		}
		usedSecretKeys[key] = true
		template.Parts = append(template.Parts, TemplatePart{Secret: value})
		rest = rest[start+end+1:]
	}
}

func (loader *loader) compileGrants(where string, common *rawCommon, rule *Rule) {
	if common.Methods != nil || common.Paths != nil {
		if common.Methods == nil || common.Paths == nil || len(*common.Methods) == 0 || len(*common.Paths) == 0 {
			loader.addProblem(where, "methods and paths must both be given and not empty")
		} else {
			var methods []string
			anyMethod := false
			for _, method := range *common.Methods {
				switch {
				case method == "*":
					anyMethod = true
				case method == "CONNECT":
					loader.addProblem(where, "method CONNECT is not allowed in rules")
				case method == "TRACE" || method == "TRACK":
					loader.addProblem(where, "method %s is never forwarded (it echoes injected secrets)", method)
				case !isValidToken(method) || strings.ToUpper(method) != method:
					loader.addProblem(where, "method %q must be an upper-case HTTP method", method)
				case !slices.Contains(methods, method):
					methods = append(methods, method)
				}
			}
			if anyMethod && len(methods) > 0 {
				loader.addProblem(where, "\"*\" must be the only method")
			}
			slices.Sort(methods)
			for _, pathText := range *common.Paths {
				pathPattern, parseError := parsePathPattern(pathText)
				if parseError != nil {
					loader.addProblem(where, "path %q: %v", pathText, parseError)
					continue
				}
				pathPattern.EncodedSlash = rule.AllowEncodedSlash
				rule.Grants = append(rule.Grants, Grant{Methods: methods, AnyMethod: anyMethod, Path: pathPattern})
			}
		}
	}
	if common.Git != nil {
		git := &Git{}
		if len(common.Git.Repositories) == 0 {
			loader.addProblem(where, "git.repos must not be empty")
		}
		for _, repositoryText := range common.Git.Repositories {
			repositoryPattern, parseError := parseRepoPattern(repositoryText)
			if parseError != nil {
				loader.addProblem(where, "git.repos %q: %v", repositoryText, parseError)
				continue
			}
			git.Repositories = append(git.Repositories, repositoryPattern)
		}
		if common.Git.Fetch != nil {
			git.Fetch = *common.Git.Fetch
		}
		if common.Git.PushReferences != nil {
			for _, reference := range *common.Git.PushReferences {
				if patternError := checkReferencePattern(reference); patternError != nil {
					loader.addProblem(where, "git.push_refs %q: %v", reference, patternError)
					continue
				}
				git.PushReferences = append(git.PushReferences, reference)
			}
		}
		if common.Git.PushOptions != nil {
			for _, option := range *common.Git.PushOptions {
				switch {
				case option == "" || target.HasControlCharacter(option):
					loader.addProblem(where, "git.push_options %q: empty or with control characters", option)
				case strings.Contains(strings.TrimSuffix(option, "*"), "*"):
					loader.addProblem(where, "git.push_options %q: \"*\" only at the end, for any rest", option)
				case slices.Contains(git.PushOptions, option):
					loader.addProblem(where, "git.push_options %q: listed twice", option)
				default:
					git.PushOptions = append(git.PushOptions, option)
				}
			}
			if len(git.PushOptions) > 0 && len(git.PushReferences) == 0 {
				loader.addProblem(where, "git.push_options without push_refs: the rule allows no push")
			}
		}
		if !git.Fetch && len(git.PushReferences) == 0 {
			loader.addProblem(where, "git grants nothing: set fetch: true or push_refs")
		}
		rule.Git = git
	}
	if len(rule.Grants) == 0 && rule.Git == nil && common.Methods == nil && common.Git == nil {
		loader.addProblem(where, "rule without grant: add methods and paths, or git")
	}
}

func parsePathPattern(text string) (PathPattern, error) {
	if !strings.HasPrefix(text, "/") {
		return PathPattern{}, errors.New("must start with /")
	}
	pattern := PathPattern{Text: text}
	body := text[1:]
	if body == "" {
		pattern.Prefix = true
		return pattern, nil
	}
	if strings.HasSuffix(body, "/") {
		pattern.Prefix = true
		body = strings.TrimSuffix(body, "/")
	}
	for _, segment := range strings.Split(body, "/") {
		decoded, unescapeError := url.PathUnescape(segment)
		switch {
		case unescapeError != nil:
			return PathPattern{}, errors.New("invalid percent encoding")
		case segment == "":
			return PathPattern{}, errors.New("empty segment (//)")
		case target.IsDotSegment(decoded):
			return PathPattern{}, errors.New("dot segment")
		case segment != "*" && strings.Contains(segment, "*"):
			return PathPattern{}, errors.New("\"*\" only as a whole segment")
		case target.HasControlCharacter(decoded):
			return PathPattern{}, errors.New("control character")
		}
		pattern.Segments = append(pattern.Segments, decoded)
		pattern.Wildcards = append(pattern.Wildcards, segment == "*")
	}
	return pattern, nil
}

// parseRepoPattern parses a repository pattern ("org/*"): an exact pattern
// over the repository segments, written without percent encoding.
func parseRepoPattern(text string) (PathPattern, error) {
	text = strings.Trim(text, "/")
	if text == "" {
		return PathPattern{}, errors.New("empty")
	}
	pattern := PathPattern{Text: text}
	segments := strings.Split(text, "/")
	segments[len(segments)-1] = strings.TrimSuffix(segments[len(segments)-1], ".git")
	for _, segment := range segments {
		switch {
		case segment == "":
			return PathPattern{}, errors.New("empty segment")
		case target.IsDotSegment(segment):
			return PathPattern{}, errors.New("dot segment")
		case segment != "*" && strings.ContainsAny(segment, "*?[]\\"):
			return PathPattern{}, errors.New("\"*\" only as a whole segment")
		}
		pattern.Segments = append(pattern.Segments, segment)
		pattern.Wildcards = append(pattern.Wildcards, segment == "*")
	}
	return pattern, nil
}

func checkReferencePattern(pattern string) error {
	if !strings.HasPrefix(pattern, "refs/") {
		return errors.New("must start with refs/")
	}
	if strings.ContainsAny(pattern, "?[]\\") || strings.Contains(pattern, "..") || strings.Contains(pattern, "//") {
		return errors.New("only \"*\" is allowed as wildcard")
	}
	if _, matchError := path.Match(pattern, "refs/x"); matchError != nil {
		return errors.New("invalid pattern")
	}
	return nil
}

// checkConflicts rejects pairs of rules that would tie at run time: the
// same agents, scheme class, host pattern and port, and an identical path
// pattern with overlapping methods (or an identical git repo pattern).
func (loader *loader) checkConflicts() {
	rules := loader.configuration.Rules
	for firstIndex := 0; firstIndex < len(rules); firstIndex++ {
		for secondIndex := firstIndex + 1; secondIndex < len(rules); secondIndex++ {
			first, second := rules[firstIndex], rules[secondIndex]
			if !slices.ContainsFunc(first.Agents, second.AllowsAgent) {
				continue
			}
			if !targetsOverlap(first, second) {
				continue
			}
			if overlap := grantsOverlap(first, second); overlap != "" {
				loader.addProblem("", "rules %s and %s overlap equally specific (%s); make one more specific or merge them", first.ID, second.ID, overlap)
			}
		}
	}
}

// checkEgressServiceHosts warns about egress.allow entries that can never
// apply: CONNECT to a host with a service rule is always refused, so such
// hosts only work through the proxy URL form. One warning per entry.
func (loader *loader) checkEgressServiceHosts() {
	check := func(where string, list []HostPort) {
		for _, allowed := range list {
			for _, rule := range loader.configuration.Rules {
				conflict := slices.IndexFunc(rule.Targets, func(ruleTarget Target) bool {
					return allowed.Host.Covers(ruleTarget.Host) || ruleTarget.Host.Covers(allowed.Host)
				})
				if conflict >= 0 {
					loader.addWarning(where, "%s: overlaps %s of rule %s; CONNECT to a host with a service rule is always refused, use the proxy URL form",
						allowed.Host, rule.Targets[conflict].Host, rule.ID)
					break
				}
			}
		}
	}
	check("egress.allow", loader.configuration.Egress.Allow)
	for _, agent := range loader.configuration.Agents {
		check("egress.agents."+agent.Name+".allow", loader.configuration.Egress.Agents[agent.Name].Allow)
	}
}

// checkShadows warns where a rule with a more specific host takes a host
// away from a wildcard rule of the same agent: there, only the specific
// rules apply (see Match). One warning per shadowed rule and host pattern.
func (loader *loader) checkShadows() {
	rules := loader.configuration.Rules
	seen := map[string]bool{}
	for _, specific := range rules {
		for _, wildcard := range rules {
			if specific == wildcard || !slices.ContainsFunc(specific.Agents, wildcard.AllowsAgent) {
				continue
			}
			for _, specificTarget := range specific.Targets {
				for _, wildcardTarget := range wildcard.Targets {
					if schemeClass(specificTarget.Scheme) != schemeClass(wildcardTarget.Scheme) || specificTarget.Port != wildcardTarget.Port ||
						!wildcardTarget.Host.Less(specificTarget.Host) || !wildcardTarget.Host.Covers(specificTarget.Host) {
						continue
					}
					key := wildcard.ID + "\x00" + specificTarget.String()
					if seen[key] {
						continue
					}
					seen[key] = true
					loader.addWarning("rules", "%s has rules of its own (%s), so rule %s (%s) does not apply there",
						specificTarget, specific.ID, wildcard.ID, wildcardTarget.Host)
				}
			}
		}
	}
}

// checkNarrowerRules warns wherever a broader rule of the same agent and
// host still allows something on the paths or repositories of a narrower
// rule that the narrower rule does not grant itself. Below host level
// rules only add: a request passes when any rule of the level allows it,
// and the most specific pattern only decides which rule (and secret)
// handles it. A narrower path with other methods, or a repository without
// push, therefore leaves the rest to the broader rule, whether that is
// meant or not. A rule that grants everything the broader one allows on
// its paths says what holds there, and the warning stops.
func (loader *loader) checkNarrowerRules() {
	seen := map[string]bool{}
	// One warning per narrower pattern and broader rule, whichever agent
	// and whichever of several rules with that pattern comes first.
	warn := func(narrow *Rule, narrowText, own string, broad *Rule, broadText, left string) {
		key := strings.Join([]string{narrowText, broad.ID, broadText}, "\x00")
		if seen[key] {
			return
		}
		seen[key] = true
		loader.addWarning("rules", "%s (%s) grants %s, yet %s (%s) still allows %s there: on one host a narrower rule adds to a broader one, it does not restrict it; "+
			"if that is meant, grant it in the narrower rule too",
			narrow.ID, narrowText, own, broad.ID, broadText, left)
	}
	for _, agent := range loader.configuration.Agents {
		var rules []*Rule
		for _, rule := range loader.configuration.Rules {
			if rule.AllowsAgent(agent.Name) {
				rules = append(rules, rule)
			}
		}
		for _, narrow := range rules {
			// What the agent may do on exactly a pattern of narrow comes
			// from every rule that shares a target with it.
			var sameTarget []*Rule
			for _, rule := range rules {
				if rule == narrow || targetsOverlap(rule, narrow) {
					sameTarget = append(sameTarget, rule)
				}
			}
			for _, broad := range sameTarget {
				if broad == narrow {
					continue
				}
				for _, narrowGrant := range narrow.Grants {
					for _, broadGrant := range broad.Grants {
						if !narrowGrant.Path.inside(broadGrant.Path) {
							continue
						}
						granted := methodsOn(sameTarget, narrowGrant.Path)
						if left := granted.missing(broadGrant); left != "" {
							warn(narrow, narrowGrant.Path.Text, methodsOn([]*Rule{narrow}, narrowGrant.Path).String(), broad, broadGrant.Path.Text, left)
						}
					}
				}
				if narrow.Git == nil || broad.Git == nil {
					continue
				}
				for _, narrowRepository := range narrow.Git.Repositories {
					for _, broadRepository := range broad.Git.Repositories {
						if !narrowRepository.inside(broadRepository) {
							continue
						}
						fetch, push := operationsOn(sameTarget, narrowRepository)
						broadPush := len(broad.Git.PushReferences) > 0
						// A git rule grants fetch, push or both, so the
						// rules of a pattern without fetch grant push, and
						// those of one without push grant fetch.
						switch {
						case broad.Git.Fetch && !fetch:
							warn(narrow, "git repos "+narrowRepository.Text, "push", broad, broadRepository.Text, "fetch")
						case broadPush && !push:
							warn(narrow, "git repos "+narrowRepository.Text, "fetch", broad, broadRepository.Text, "push")
						}
					}
				}
			}
		}
	}
}

// inside reports whether the pattern is a narrower version of broad: broad
// matches whatever it matches, and it ranks higher.
func (pattern PathPattern) inside(broad PathPattern) bool {
	return broad.covers(pattern) && pattern.specificity() != broad.specificity()
}

// methodSet collects the methods of grants.
type methodSet struct {
	anyMethod bool
	methods   []string
}

// methodsOn returns the methods the rules grant on exactly the pattern.
func methodsOn(rules []*Rule, pattern PathPattern) methodSet {
	var granted methodSet
	for _, rule := range rules {
		for _, grant := range rule.Grants {
			if !grant.Path.ties(pattern) || !grant.Path.covers(pattern) {
				continue
			}
			granted.anyMethod = granted.anyMethod || grant.AnyMethod
			for _, method := range grant.Methods {
				if !slices.Contains(granted.methods, method) {
					granted.methods = append(granted.methods, method)
				}
			}
		}
	}
	slices.Sort(granted.methods)
	return granted
}

// missing names the methods of grant that are not in the set, or "".
func (set methodSet) missing(grant Grant) string {
	switch {
	case set.anyMethod:
		return ""
	case grant.AnyMethod:
		return "every other method"
	}
	var left []string
	for _, method := range grant.Methods {
		if !slices.Contains(set.methods, method) {
			left = append(left, method)
		}
	}
	return strings.Join(left, ", ")
}

func (set methodSet) String() string {
	if set.anyMethod {
		return "every method"
	}
	return strings.Join(set.methods, ", ")
}

// operationsOn reports what the git rules grant on exactly the repository
// pattern.
func operationsOn(rules []*Rule, pattern PathPattern) (fetch, push bool) {
	for _, rule := range rules {
		if rule.Git == nil {
			continue
		}
		for _, repository := range rule.Git.Repositories {
			if repository.ties(pattern) && repository.covers(pattern) {
				fetch = fetch || rule.Git.Fetch
				push = push || len(rule.Git.PushReferences) > 0
			}
		}
	}
	return fetch, push
}

// checkSources warns about agents without sources: their token works
// from every address that reaches the proxy, so whoever reads it (another
// container on the same network, a log, a process list) can use it.
func (loader *loader) checkSources() {
	var open []string
	for _, agent := range loader.configuration.Agents {
		if len(agent.Sources) == 0 {
			open = append(open, agent.Name)
		}
	}
	if len(open) == 0 {
		return
	}
	names := strings.Join(open[:min(len(open), maximumNamedAgents)], ", ")
	if len(open) > maximumNamedAgents {
		names += fmt.Sprintf(" and %d more", len(open)-maximumNamedAgents)
	}
	loader.addWarning("agents", "without sources, the token works from any address: %s; set sources to the address of the agent", names)
}

// maximumNamedAgents bounds the names in one warning.
const maximumNamedAgents = 5

func targetsOverlap(first, second *Rule) bool {
	for _, firstTarget := range first.Targets {
		for _, secondTarget := range second.Targets {
			if schemeClass(firstTarget.Scheme) == schemeClass(secondTarget.Scheme) &&
				firstTarget.Port == secondTarget.Port &&
				firstTarget.Host.String() == secondTarget.Host.String() {
				return true
			}
		}
	}
	return false
}

func grantsOverlap(first, second *Rule) string {
	for _, firstGrant := range first.Grants {
		for _, secondGrant := range second.Grants {
			if !firstGrant.Path.ties(secondGrant.Path) {
				continue
			}
			if firstGrant.AnyMethod || secondGrant.AnyMethod || slices.ContainsFunc(firstGrant.Methods, secondGrant.AllowsMethod) {
				if firstGrant.Path.Text == secondGrant.Path.Text {
					return "path " + firstGrant.Path.Text
				}
				return "paths " + firstGrant.Path.Text + " and " + secondGrant.Path.Text
			}
		}
	}
	if first.Git != nil && second.Git != nil {
		for _, firstRepository := range first.Git.Repositories {
			for _, secondRepository := range second.Git.Repositories {
				if firstRepository.ties(secondRepository) {
					if firstRepository.Text == secondRepository.Text {
						return "git repos " + firstRepository.Text
					}
					return "git repos " + firstRepository.Text + " and " + secondRepository.Text
				}
			}
		}
	}
	return ""
}

func isTokenCharacter(character byte) bool {
	return character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' ||
		character >= '0' && character <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", character) >= 0
}
