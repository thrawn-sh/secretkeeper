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
	"strconv"
	"strings"

	"code.shadowhunt.de/open-source/secretkeeper/internal/hostmatch"
	"code.shadowhunt.de/open-source/secretkeeper/internal/secret"
)

// Options changes how files referenced by the configuration are read.
type Options struct {
	// LoadSecret reads a secret file; nil means secret.Load.
	LoadSecret func(name, path string) (*secret.Value, error)
	// ReadFile reads other files (ca_file); nil means os.ReadFile.
	ReadFile func(path string) ([]byte, error)
}

// Error lists every problem found in a configuration.
type Error struct {
	Problems []string
}

func (e *Error) Error() string {
	return "invalid configuration:\n  " + strings.Join(e.Problems, "\n  ")
}

// Load reads and validates a configuration file. Relative paths in the
// file are relative to its directory.
func Load(file string, opts Options) (*Config, error) {
	data, err := os.ReadFile(file) // #nosec G304 -- operator-supplied config path
	if err != nil {
		return nil, &Error{Problems: []string{"cannot read configuration file: " + pathErr(err)}}
	}
	cfg, err := Parse(data, filepath.Dir(file), opts)
	if err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(file)
	if err != nil {
		abs = file
	}
	cfg.Files = append([]string{abs}, cfg.Files...)
	return cfg, nil
}

func pathErr(err error) string {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "file does not exist"
	case errors.Is(err, os.ErrPermission):
		return "file not readable"
	default:
		return "read failed"
	}
}

// Parse validates configuration data.
func Parse(data []byte, baseDir string, opts Options) (*Config, error) {
	if opts.LoadSecret == nil {
		opts.LoadSecret = secret.Load
	}
	if opts.ReadFile == nil {
		opts.ReadFile = os.ReadFile
	}
	var raw rawConfig
	if err := decodeStrict(data, &raw); err != nil {
		return nil, &Error{Problems: strings.Split(err.Error(), "\n")}
	}
	l := &loader{opts: opts, baseDir: baseDir, cfg: &Config{agents: map[string]*Agent{}}, secrets: map[string]*secret.Value{}}
	l.load(&raw)
	if len(l.problems) > 0 {
		return nil, &Error{Problems: l.problems}
	}
	return l.cfg, nil
}

type loader struct {
	opts     Options
	baseDir  string
	cfg      *Config
	problems []string
	secrets  map[string]*secret.Value // by secret name, lookup only
}

func (l *loader) errorf(where, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if where != "" {
		msg = where + ": " + msg
	}
	l.problems = append(l.problems, msg)
}

func (l *loader) warnf(where, format string, args ...any) {
	l.cfg.Warnings = append(l.cfg.Warnings, where+": "+fmt.Sprintf(format, args...))
}

func (l *loader) path(p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(l.baseDir, p)
}

func validName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i, r := range s {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || (i > 0 && (r == '-' || r == '_' || r == '.'))
		if !ok {
			return false
		}
	}
	return true
}

func (l *loader) load(raw *rawConfig) {
	if raw.Version != 1 {
		l.errorf("version", "must be 1")
	}
	l.cfg.Listen = Listen{Proxy: ":8080", Health: ":9090"}
	if raw.Listen.Proxy != nil {
		l.cfg.Listen.Proxy = *raw.Listen.Proxy
		if *raw.Listen.Proxy == "" {
			l.errorf("listen.proxy", "must not be empty")
		}
	}
	if raw.Listen.Health != nil {
		l.cfg.Listen.Health = *raw.Listen.Health
	}
	switch raw.Log.Level {
	case "", "error", "warn", "info", "debug":
	default:
		l.errorf("log.level", "must be error, warn, info or debug")
	}
	switch raw.Log.Format {
	case "", "json", "text":
	default:
		l.errorf("log.format", "must be json or text")
	}
	l.cfg.Log = Log(raw.Log)

	l.loadAgents(raw.Agents)
	l.loadEgress(raw.Egress)

	if len(raw.Services) == 0 {
		l.errorf("services", "no services defined")
	}
	seen := map[string]bool{}
	for i := range raw.Services {
		s := &raw.Services[i]
		where := fmt.Sprintf("services[%d]", i)
		if !validName(s.Name) {
			l.errorf(where, "name missing or invalid (letters, digits, - _ .)")
			continue
		}
		where += " (" + s.Name + ")"
		if seen[s.Name] {
			l.errorf(where, "duplicate service name")
			continue
		}
		seen[s.Name] = true
		l.loadService(where, s)
	}
	l.checkConflicts()

	names := make([]string, 0, len(l.secrets))
	for n := range l.secrets {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		l.cfg.Secrets = append(l.cfg.Secrets, l.secrets[n])
	}
}

func (l *loader) loadAgents(raw map[string]rawAgent) {
	if len(raw) == 0 {
		l.errorf("agents", "no agents defined")
	}
	names := make([]string, 0, len(raw))
	for n := range raw {
		names = append(names, n)
	}
	slices.Sort(names)
	hashes := map[[32]byte]string{}
	for _, name := range names {
		ra := raw[name]
		where := "agents." + name
		if !validName(name) {
			l.errorf(where, "invalid agent name")
			continue
		}
		a := &Agent{Name: name}
		h, err := hex.DecodeString(ra.TokenSHA256)
		if err != nil || len(h) != 32 {
			l.errorf(where, "token_sha256 must be 64 hex digits (secretkeeper token prints it)")
		} else {
			copy(a.TokenHash[:], h)
			if other, dup := hashes[a.TokenHash]; dup {
				l.errorf(where, "same token as agent %s", other)
			}
			hashes[a.TokenHash] = name
		}
		for _, s := range ra.Sources {
			p, err := parsePrefix(s)
			if err != nil {
				l.errorf(where, "source %q: not an IP address or CIDR", s)
				continue
			}
			a.Sources = append(a.Sources, p)
		}
		l.cfg.Agents = append(l.cfg.Agents, a)
		l.cfg.agents[name] = a
	}
}

func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func (l *loader) loadEgress(raw *rawEgress) {
	if raw == nil {
		return
	}
	switch raw.Default {
	case "", "deny":
	case "allow":
		l.cfg.Egress.DefaultAllow = true
	default:
		l.errorf("egress.default", "must be deny or allow")
	}
	parse := func(list []string, field string) []HostPort {
		var out []HostPort
		for _, s := range list {
			hp, err := parseHostPort(s, 443)
			if err != nil {
				l.errorf(field, "%q: %v", s, err)
				continue
			}
			out = append(out, hp)
		}
		return out
	}
	l.cfg.Egress.Allow = parse(raw.Allow, "egress.allow")
	l.cfg.Egress.Deny = parse(raw.Deny, "egress.deny")
	if !l.cfg.Egress.DefaultAllow && len(raw.Deny) > 0 {
		l.warnf("egress.deny", "has no effect with default: deny")
	}
}

// parseHostPort parses "host", "host:port" or "[v6]:port".
func parseHostPort(s string, defPort int) (HostPort, error) {
	host, port := s, defPort
	if i := strings.LastIndex(s, ":"); i >= 0 && (!strings.HasPrefix(s, "[") || strings.HasSuffix(s[:i], "]")) {
		p, err := strconv.Atoi(s[i+1:])
		if err != nil || p < 1 || p > 65535 || strconv.Itoa(p) != s[i+1:] {
			return HostPort{}, errors.New("invalid port")
		}
		host, port = s[:i], p
	}
	pat, err := hostmatch.Parse(host)
	if err != nil {
		return HostPort{}, err
	}
	return HostPort{Host: pat, Port: port}, nil
}

// parseTarget parses "scheme://host:port".
func parseTarget(s string) (Target, error) {
	scheme, rest, ok := strings.Cut(s, "://")
	if !ok {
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
	i := strings.LastIndex(rest, ":")
	if i < 0 || strings.HasSuffix(rest, "]") {
		return Target{}, errors.New("port is required")
	}
	hp, err := parseHostPort(rest, 0)
	if err != nil {
		return Target{}, err
	}
	return Target{Scheme: scheme, Host: hp.Host, Port: hp.Port}, nil
}

// effective holds a rule's fields after inheritance.
type effective struct {
	agents       *[]string
	target       *string
	targets      *[]string
	inject       *[]rawInject
	privateCIDRs *[]string
	caFile       *string
	rewrite      *bool
	logPath      *string
	broad        *bool
}

func inherit(svc, rule *rawCommon) effective {
	e := effective{svc.Agents, svc.Target, svc.Targets, svc.Inject, svc.PrivateCIDRs, svc.CAFile, svc.RewriteResponses, svc.LogPath, svc.BroadSecret}
	if rule == nil {
		return e
	}
	if rule.Agents != nil {
		e.agents = rule.Agents
	}
	if rule.Target != nil || rule.Targets != nil {
		e.target, e.targets = rule.Target, rule.Targets
	}
	if rule.Inject != nil {
		e.inject = rule.Inject
	}
	if rule.PrivateCIDRs != nil {
		e.privateCIDRs = rule.PrivateCIDRs
	}
	if rule.CAFile != nil {
		e.caFile = rule.CAFile
	}
	if rule.RewriteResponses != nil {
		e.rewrite = rule.RewriteResponses
	}
	if rule.LogPath != nil {
		e.logPath = rule.LogPath
	}
	if rule.BroadSecret != nil {
		e.broad = rule.BroadSecret
	}
	return e
}

func (l *loader) loadService(where string, s *rawService) {
	if s.Target != nil && s.Targets != nil {
		l.errorf(where, "use target or targets, not both")
	}
	// Secrets of the service, by placeholder key ("" for {secret}).
	svcSecrets := map[string]*secret.Value{}
	switch {
	case s.Secret != nil && s.Secrets != nil:
		l.errorf(where, "use secret or secrets, not both")
	case s.Secret != nil:
		l.loadSecret(where, s.Name, *s.Secret, svcSecrets, "")
	case s.Secrets != nil:
		keys := make([]string, 0, len(s.Secrets))
		for k := range s.Secrets {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if !validName(k) || strings.Contains(k, ".") {
				l.errorf(where, "secret key %q invalid", k)
				continue
			}
			l.loadSecret(where, s.Name+"."+k, s.Secrets[k], svcSecrets, k)
		}
	}
	used := map[string]bool{}

	hasGrant := s.Methods != nil || s.Paths != nil || s.Git != nil
	switch {
	case s.Rules != nil && hasGrant:
		l.errorf(where, "has rules and its own methods/paths/git; use one form")
		return
	case s.Rules == nil && !hasGrant:
		l.errorf(where, "service without grant: add rules, or methods and paths, or git (allow all only with methods: [\"*\"] and paths: [/])")
		return
	case s.Rules != nil && len(*s.Rules) == 0:
		l.errorf(where, "service without grant: rules is empty")
		return
	}

	if s.Rules == nil {
		l.addRule(where, s.Name, s.Name, &s.rawCommon, inherit(&s.rawCommon, nil), svcSecrets, used)
	} else {
		seen := map[string]bool{}
		for i := range *s.Rules {
			r := &(*s.Rules)[i]
			rw := fmt.Sprintf("%s rules[%d]", where, i)
			if !validName(r.Name) {
				l.errorf(rw, "name missing or invalid")
				continue
			}
			rw += " (" + r.Name + ")"
			if seen[r.Name] {
				l.errorf(rw, "duplicate rule name")
				continue
			}
			seen[r.Name] = true
			if r.Target != nil && r.Targets != nil {
				l.errorf(rw, "use target or targets, not both")
			}
			l.addRule(rw, s.Name, s.Name+"/"+r.Name, r, inherit(&s.rawCommon, r), svcSecrets, used)
		}
	}
	keys := make([]string, 0, len(svcSecrets))
	for k := range svcSecrets {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if !used[k] {
			l.warnf(where, "secret %s is not used by any inject", svcSecrets[k].Name())
		}
	}
}

func (l *loader) loadSecret(where, name, p string, into map[string]*secret.Value, key string) {
	if p == "" {
		l.errorf(where, "secret path is empty")
		return
	}
	full := l.path(p)
	v, err := l.opts.LoadSecret(name, full)
	if err != nil {
		l.errorf(where, "%v", err)
		return
	}
	if v.Length() < secret.ShortLen {
		l.warnf(where, "secret %s is shorter than %d bytes; redaction may mask unrelated text", name, secret.ShortLen)
	}
	into[key] = v
	l.secrets[name] = v
	l.cfg.Files = append(l.cfg.Files, full)
}

var deniedHeaders = map[string]bool{
	"Host": true, "Content-Length": true, "Transfer-Encoding": true, "Connection": true,
	"Upgrade": true, "Te": true, "Trailer": true, "Keep-Alive": true, "Forwarded": true,
}

func validToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isTokenChar(c) {
			return false
		}
	}
	return true
}

func (l *loader) addRule(where, service, id string, own *rawCommon, e effective, secrets map[string]*secret.Value, used map[string]bool) {
	r := &Rule{ID: id, Service: service, agentSet: map[string]bool{}, RewriteResponses: true}

	// agents
	if e.agents == nil || len(*e.agents) == 0 {
		l.errorf(where, "no agents (set agents on the service or rule)")
	} else {
		for _, a := range *e.agents {
			if l.cfg.agents[a] == nil {
				l.errorf(where, "unknown agent %q", a)
				continue
			}
			if !r.agentSet[a] {
				r.agentSet[a] = true
				r.Agents = append(r.Agents, a)
			}
		}
		slices.Sort(r.Agents)
	}

	// targets
	var targets []string
	switch {
	case e.target != nil:
		targets = []string{*e.target}
	case e.targets != nil:
		targets = *e.targets
	}
	if len(targets) == 0 {
		l.errorf(where, "no target (set target or targets on the service or rule)")
	}
	broad := false
	plain := false
	for _, ts := range targets {
		t, err := parseTarget(ts)
		if err != nil {
			l.errorf(where, "target %q: %v", ts, err)
			continue
		}
		if t.Host.Kind() == hostmatch.Many {
			broad = true
		}
		if schemeClass(t.Scheme) == "plain" {
			plain = true
		}
		r.Targets = append(r.Targets, t)
	}

	// inject
	if e.inject != nil {
		l.compileInject(where, *e.inject, secrets, used, r)
	}
	if r.UsesSecret() && plain {
		l.errorf(where, "secret over http/ws is not allowed; use https/wss targets")
	}
	if e.broad != nil {
		r.BroadSecret = *e.broad
	}
	if r.UsesSecret() && broad && !r.BroadSecret {
		l.errorf(where, "\"**\" target with a secret needs broad_secret: true")
	}

	// private_cidrs
	if e.privateCIDRs != nil {
		for _, c := range *e.privateCIDRs {
			p, err := parsePrefix(c)
			if err != nil {
				l.errorf(where, "private_cidrs %q: not an IP address or CIDR", c)
				continue
			}
			r.PrivateCIDRs = append(r.PrivateCIDRs, p)
		}
	}

	// ca_file
	if e.caFile != nil {
		data, err := l.opts.ReadFile(l.path(*e.caFile))
		if err != nil {
			l.errorf(where, "ca_file: %s", pathErr(err))
		} else {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(data) {
				l.errorf(where, "ca_file: no PEM certificates found")
			}
			r.RootCAs = pool
			l.cfg.Files = append(l.cfg.Files, l.path(*e.caFile))
		}
	}

	if e.rewrite != nil {
		r.RewriteResponses = *e.rewrite
	}
	if e.logPath != nil {
		switch *e.logPath {
		case "full":
		case "prefix":
			r.LogPathPrefix = true
		default:
			l.errorf(where, "log_path must be full or prefix")
		}
	}

	// grants (never inherited)
	l.compileGrants(where, own, r)

	l.cfg.Rules = append(l.cfg.Rules, r)
}

func (l *loader) compileInject(where string, list []rawInject, secrets map[string]*secret.Value, used map[string]bool, r *Rule) {
	seenHeader := map[string]bool{}
	seenQuery := map[string]bool{}
	subproto := false
	for i, ri := range list {
		iw := fmt.Sprintf("%s inject[%d]", where, i)
		kinds := 0
		if ri.Header != "" {
			kinds++
		}
		if ri.Query != "" {
			kinds++
		}
		if ri.WSSubprotocol != nil {
			kinds++
		}
		if ri.Basic != nil {
			kinds++
		}
		if kinds != 1 {
			l.errorf(iw, "needs exactly one of header, query, ws_subprotocol, basic")
			continue
		}
		var in Inject
		var err error
		switch {
		case ri.Header != "":
			name := textproto.CanonicalMIMEHeaderKey(ri.Header)
			switch {
			case !validToken(ri.Header):
				l.errorf(iw, "invalid header name")
				continue
			case deniedHeaders[name] || strings.HasPrefix(name, "Proxy-") || strings.HasPrefix(name, "X-Forwarded-"):
				l.errorf(iw, "header %s cannot be injected", name)
				continue
			case ri.Value == nil:
				l.errorf(iw, "header needs a value")
				continue
			}
			in = Inject{Kind: InjectHeader, Name: name}
			in.Value, err = l.template(*ri.Value, secrets, used)
			if seenHeader[name] {
				l.errorf(iw, "header %s injected twice", name)
			}
			seenHeader[name] = true
		case ri.Query != "":
			if ri.Value == nil {
				l.errorf(iw, "query needs a value")
				continue
			}
			if strings.ContainsAny(ri.Query, "&=#?% ") || hasCtl(ri.Query) {
				l.errorf(iw, "invalid query parameter name")
				continue
			}
			in = Inject{Kind: InjectQuery, Name: ri.Query}
			in.Value, err = l.template(*ri.Value, secrets, used)
			key := strings.ToLower(ri.Query)
			if seenQuery[key] {
				l.errorf(iw, "query parameter %s injected twice", ri.Query)
			}
			seenQuery[key] = true
		case ri.WSSubprotocol != nil:
			if ri.Value != nil {
				l.errorf(iw, "ws_subprotocol takes its value directly, not value")
			}
			in = Inject{Kind: InjectWSSubprotocol, Name: "Sec-Websocket-Protocol"}
			in.Value, err = l.template(*ri.WSSubprotocol, secrets, used)
			if subproto || seenHeader[in.Name] {
				l.errorf(iw, "Sec-WebSocket-Protocol injected twice")
			}
			subproto = true
		case ri.Basic != nil:
			if ri.Value != nil {
				l.errorf(iw, "basic takes user and password, not value")
			}
			if ri.Basic.User == nil || ri.Basic.Password == nil {
				l.errorf(iw, "basic needs user and password (user may be \"\")")
				continue
			}
			in = Inject{Kind: InjectBasic, Name: "Authorization"}
			in.User, err = l.template(*ri.Basic.User, secrets, used)
			if err == nil {
				if strings.Contains(*ri.Basic.User, ":") {
					err = errors.New("basic user must not contain \":\"")
				} else {
					in.Value, err = l.template(*ri.Basic.Password, secrets, used)
				}
			}
			if seenHeader[in.Name] {
				l.errorf(iw, "Authorization injected twice")
			}
			seenHeader[in.Name] = true
		}
		if err != nil {
			l.errorf(iw, "%v", err)
			continue
		}
		r.Inject = append(r.Inject, in)
	}
	seen := map[string]bool{}
	for _, in := range r.Inject {
		for _, s := range append(in.Value.Secrets(), in.User.Secrets()...) {
			if !seen[s.Name()] {
				seen[s.Name()] = true
				r.Secrets = append(r.Secrets, s)
			}
		}
	}
	slices.SortFunc(r.Secrets, func(a, b *secret.Value) int { return strings.Compare(a.Name(), b.Name()) })
}

func hasCtl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// template parses "{secret}" and "{secret.key}" placeholders.
func (l *loader) template(s string, secrets map[string]*secret.Value, used map[string]bool) (Template, error) {
	if hasCtl(s) {
		return Template{}, errors.New("value contains control characters")
	}
	var t Template
	rest := s
	for {
		i := strings.Index(rest, "{secret")
		if i < 0 {
			if rest != "" {
				t.Parts = append(t.Parts, TemplatePart{Literal: rest})
			}
			return t, nil
		}
		if i > 0 {
			t.Parts = append(t.Parts, TemplatePart{Literal: rest[:i]})
		}
		end := strings.IndexByte(rest[i:], '}')
		if end < 0 {
			return Template{}, errors.New("unterminated {secret placeholder")
		}
		ph := rest[i+1 : i+end] // "secret" or "secret.key"
		key, ok := strings.CutPrefix(ph, "secret.")
		if !ok {
			if ph != "secret" {
				return Template{}, fmt.Errorf("unknown placeholder {%s}", ph)
			}
			key = ""
		}
		v := secrets[key]
		if v == nil {
			if key == "" {
				return Template{}, errors.New("{secret} needs secret: on the service")
			}
			return Template{}, fmt.Errorf("{secret.%s} needs secrets: {%s: …} on the service", key, key)
		}
		used[key] = true
		t.Parts = append(t.Parts, TemplatePart{Secret: v})
		rest = rest[i+end+1:]
	}
}

func (l *loader) compileGrants(where string, c *rawCommon, r *Rule) {
	if c.Methods != nil || c.Paths != nil {
		if c.Methods == nil || c.Paths == nil || len(*c.Methods) == 0 || len(*c.Paths) == 0 {
			l.errorf(where, "methods and paths must both be given and not empty")
		} else {
			var methods []string
			anyMethod := false
			for _, m := range *c.Methods {
				switch {
				case m == "*":
					anyMethod = true
				case m == "CONNECT":
					l.errorf(where, "method CONNECT is not allowed in rules")
				case !validToken(m) || strings.ToUpper(m) != m:
					l.errorf(where, "method %q must be an upper-case HTTP method", m)
				case !slices.Contains(methods, m):
					methods = append(methods, m)
				}
			}
			if anyMethod && len(methods) > 0 {
				l.errorf(where, "\"*\" must be the only method")
			}
			slices.Sort(methods)
			for _, p := range *c.Paths {
				pp, err := parsePathPattern(p)
				if err != nil {
					l.errorf(where, "path %q: %v", p, err)
					continue
				}
				r.Grants = append(r.Grants, Grant{Methods: methods, AnyMethod: anyMethod, Path: pp})
			}
		}
	}
	if c.Git != nil {
		g := &Git{}
		if len(c.Git.Repos) == 0 {
			l.errorf(where, "git.repos must not be empty")
		}
		for _, s := range c.Git.Repos {
			rp, err := parseRepoPattern(s)
			if err != nil {
				l.errorf(where, "git.repos %q: %v", s, err)
				continue
			}
			g.Repos = append(g.Repos, rp)
		}
		if c.Git.Fetch != nil {
			g.Fetch = *c.Git.Fetch
		}
		if c.Git.PushRefs != nil {
			for _, ref := range *c.Git.PushRefs {
				if err := checkRefPattern(ref); err != nil {
					l.errorf(where, "git.push_refs %q: %v", ref, err)
					continue
				}
				g.PushRefs = append(g.PushRefs, ref)
			}
		}
		if !g.Fetch && len(g.PushRefs) == 0 {
			l.errorf(where, "git grants nothing: set fetch: true or push_refs")
		}
		r.Git = g
	}
	if len(r.Grants) == 0 && r.Git == nil && c.Methods == nil && c.Git == nil {
		l.errorf(where, "rule without grant: add methods and paths, or git")
	}
}

func parsePathPattern(s string) (PathPattern, error) {
	if !strings.HasPrefix(s, "/") {
		return PathPattern{}, errors.New("must start with /")
	}
	pp := PathPattern{Text: s}
	body := s[1:]
	if body == "" {
		pp.Prefix = true
		return pp, nil
	}
	if strings.HasSuffix(body, "/") {
		pp.Prefix = true
		body = strings.TrimSuffix(body, "/")
	}
	for _, seg := range strings.Split(body, "/") {
		d, err := url.PathUnescape(seg)
		switch {
		case err != nil:
			return PathPattern{}, errors.New("invalid percent encoding")
		case seg == "":
			return PathPattern{}, errors.New("empty segment (//)")
		case d == "." || d == "..":
			return PathPattern{}, errors.New("dot segment")
		case seg != "*" && strings.Contains(seg, "*"):
			return PathPattern{}, errors.New("\"*\" only as a whole segment")
		case hasCtl(d):
			return PathPattern{}, errors.New("control character")
		}
		pp.Segments = append(pp.Segments, d)
	}
	return pp, nil
}

func parseRepoPattern(s string) (RepoPattern, error) {
	s = strings.Trim(s, "/")
	if s == "" {
		return RepoPattern{}, errors.New("empty")
	}
	rp := RepoPattern{Text: s}
	segs := strings.Split(s, "/")
	segs[len(segs)-1] = strings.TrimSuffix(segs[len(segs)-1], ".git")
	for _, seg := range segs {
		switch {
		case seg == "":
			return RepoPattern{}, errors.New("empty segment")
		case seg == "." || seg == "..":
			return RepoPattern{}, errors.New("dot segment")
		case seg != "*" && strings.ContainsAny(seg, "*?[]\\"):
			return RepoPattern{}, errors.New("\"*\" only as a whole segment")
		}
	}
	rp.Segments = segs
	return rp, nil
}

func checkRefPattern(s string) error {
	if !strings.HasPrefix(s, "refs/") {
		return errors.New("must start with refs/")
	}
	if strings.ContainsAny(s, "?[]\\") || strings.Contains(s, "..") || strings.Contains(s, "//") {
		return errors.New("only \"*\" is allowed as wildcard")
	}
	if _, err := path.Match(s, "refs/x"); err != nil {
		return errors.New("invalid pattern")
	}
	return nil
}

// checkConflicts rejects pairs of rules that would tie at run time: the
// same agents, scheme class, host pattern and port, and an identical path
// pattern with overlapping methods (or an identical git repo pattern).
func (l *loader) checkConflicts() {
	rules := l.cfg.Rules
	for i := 0; i < len(rules); i++ {
		for j := i + 1; j < len(rules); j++ {
			a, b := rules[i], rules[j]
			if !slices.ContainsFunc(a.Agents, b.AllowsAgent) {
				continue
			}
			if !targetsOverlap(a, b) {
				continue
			}
			if p := grantsOverlap(a, b); p != "" {
				l.errorf("", "rules %s and %s overlap equally specific (%s); make one more specific or merge them", a.ID, b.ID, p)
			}
		}
	}
}

func targetsOverlap(a, b *Rule) bool {
	for _, ta := range a.Targets {
		for _, tb := range b.Targets {
			if schemeClass(ta.Scheme) == schemeClass(tb.Scheme) && ta.Port == tb.Port && ta.Host.String() == tb.Host.String() {
				return true
			}
		}
	}
	return false
}

func grantsOverlap(a, b *Rule) string {
	for _, ga := range a.Grants {
		for _, gb := range b.Grants {
			if ga.Path.Text != gb.Path.Text {
				continue
			}
			if ga.AnyMethod || gb.AnyMethod || slices.ContainsFunc(ga.Methods, gb.AllowsMethod) {
				return "path " + ga.Path.Text
			}
		}
	}
	if a.Git != nil && b.Git != nil {
		for _, ra := range a.Git.Repos {
			for _, rb := range b.Git.Repos {
				if strings.Join(ra.Segments, "/") == strings.Join(rb.Segments, "/") {
					return "git repos " + ra.Text
				}
			}
		}
	}
	return ""
}

func isTokenChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}
