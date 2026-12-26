// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v4"
)

// The raw file structure. Pointers distinguish "absent" (inherit) from an
// explicit value, including an explicit empty list.

type rawConfig struct {
	Version  int                 `yaml:"version"`
	Listen   rawListen           `yaml:"listen"`
	Log      rawLog              `yaml:"log"`
	Agents   map[string]rawAgent `yaml:"agents"`
	Egress   *rawEgress          `yaml:"egress"`
	Services []rawService        `yaml:"services"`
}

type rawListen struct {
	Proxy  *string `yaml:"proxy"`
	Health *string `yaml:"health"`

	MetricsTokenSHA256 string `yaml:"metrics_token_sha256"`

	MaxConnections          *int `yaml:"max_connections"`
	MaxConnectionsPerSource *int `yaml:"max_connections_per_source"`
	ShutdownSeconds         *int `yaml:"shutdown_seconds"`
	ResponseIdleSeconds     *int `yaml:"response_idle_seconds"`
	TunnelIdleSeconds       *int `yaml:"tunnel_idle_seconds"`
}

type rawLog struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"`
}

type rawAgent struct {
	TokenSHA256           string   `yaml:"token_sha256"`
	Sources               []string `yaml:"sources"`
	MaxConcurrentRequests *int     `yaml:"max_concurrent_requests"`
	MaxRequestsPerMinute  *int     `yaml:"max_requests_per_minute"`
}

type rawEgress struct {
	Default string                    `yaml:"default"`
	Allow   []string                  `yaml:"allow"`
	Deny    []string                  `yaml:"deny"`
	Agents  map[string]rawAgentEgress `yaml:"agents"`
}

// rawAgentEgress holds the egress lists of one agent.
type rawAgentEgress struct {
	Allow []string `yaml:"allow"`
	Deny  []string `yaml:"deny"`
}

// rawCommon holds the fields shared by services and rules.
type rawCommon struct {
	Name               string       `yaml:"name"`
	Agents             *[]string    `yaml:"agents"`
	Target             *string      `yaml:"target"`
	Targets            *[]string    `yaml:"targets"`
	Inject             *[]rawInject `yaml:"inject"`
	PrivateCIDRs       *[]string    `yaml:"private_cidrs"`
	CAFile             *string      `yaml:"ca_file"`
	Methods            *[]string    `yaml:"methods"`
	Paths              *[]string    `yaml:"paths"`
	Git                *rawGit      `yaml:"git"`
	RewriteResponses   *bool        `yaml:"rewrite_responses"`
	LogPath            *string      `yaml:"log_path"`
	BroadSecret        *bool        `yaml:"broad_secret"`
	AllowEncodedSlash  *bool        `yaml:"allow_encoded_slash"`
	ForwardCredentials *[]string    `yaml:"forward_credentials"`
	WebSocket          *bool        `yaml:"websocket"`
}

type rawService struct {
	rawCommon        `yaml:",inline"`
	Secret           *string           `yaml:"secret"`
	Secrets          map[string]string `yaml:"secrets"`
	AllowShortSecret *bool             `yaml:"allow_short_secret"`
	Rules            *[]rawCommon      `yaml:"rules"`
}

type rawInject struct {
	Header               string    `yaml:"header"`
	Query                string    `yaml:"query"`
	Value                *string   `yaml:"value"`
	WebSocketSubprotocol *string   `yaml:"ws_subprotocol"`
	Basic                *rawBasic `yaml:"basic"`
}

type rawBasic struct {
	User     *string `yaml:"user"`
	Password *string `yaml:"password"`
}

type rawGit struct {
	Repositories   []string  `yaml:"repos"`
	Fetch          *bool     `yaml:"fetch"`
	PushReferences *[]string `yaml:"push_refs"`
	PushOptions    *[]string `yaml:"push_options"`
}

// yaml11Booleans are plain scalars that YAML 1.1 reads as booleans. They
// must be quoted, so that nobody wonders what they mean.
var yaml11Booleans = map[string]bool{
	"y": true, "n": true, "yes": true, "no": true, "on": true, "off": true,
}

// decodeStrict parses one YAML document with the strict rules: no anchors,
// aliases, tags, merge keys or duplicate keys, no YAML 1.1 booleans, no
// unknown fields, exactly one document.
func decodeStrict(data []byte, destination any) error {
	var document yaml.Node
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	if decodeError := decoder.Decode(&document); decodeError != nil {
		if errors.Is(decodeError, io.EOF) {
			return errors.New("empty configuration")
		}
		return cleanYAMLError(decodeError)
	}
	var extraDocument yaml.Node
	if secondDecodeError := decoder.Decode(&extraDocument); !errors.Is(secondDecodeError, io.EOF) {
		return errors.New("more than one YAML document")
	}
	var problems []string
	checkNode(&document, &problems)
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "\n"))
	}
	decoder = yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if decodeError := decoder.Decode(destination); decodeError != nil {
		return cleanYAMLError(decodeError)
	}
	return nil
}

func checkNode(node *yaml.Node, problems *[]string) {
	report := func(message string) {
		*problems = append(*problems, fmt.Sprintf("line %d: %s", node.Line, message))
	}
	if node.Anchor != "" {
		report("anchors (&) are not allowed")
	}
	if node.Style&yaml.TaggedStyle != 0 {
		report("tags (!) are not allowed")
	}
	switch node.Kind {
	case yaml.AliasNode:
		report("aliases (*) are not allowed; quote patterns that start with \"*\"")
		return
	case yaml.ScalarNode:
		if node.Style == 0 && yaml11Booleans[strings.ToLower(node.Value)] {
			report(fmt.Sprintf("ambiguous value %q: use true/false or quote it", node.Value))
		}
	case yaml.MappingNode:
		seenKeys := map[string]bool{}
		for index := 0; index+1 < len(node.Content); index += 2 {
			key := node.Content[index]
			if key.Value == "<<" {
				*problems = append(*problems, fmt.Sprintf("line %d: merge keys (<<) are not allowed", key.Line))
			}
			if seenKeys[key.Value] {
				*problems = append(*problems, fmt.Sprintf("line %d: duplicate key %q", key.Line, key.Value))
			}
			seenKeys[key.Value] = true
			// An empty value ("inject:") would mean "inherit" for some
			// fields, where the author may have meant "none": refused.
			if value := node.Content[index+1]; value.Kind == yaml.ScalarNode && value.ShortTag() == "!!null" {
				*problems = append(*problems, fmt.Sprintf("line %d: %q has no value; write [] for an empty list or remove the key", key.Line, key.Value))
			}
		}
	}
	for _, child := range node.Content {
		checkNode(child, problems)
	}
}

// cleanYAMLError drops the "yaml: " prefix, the summary line of grouped
// errors and internal type names.
func cleanYAMLError(yamlError error) error {
	message := strings.ReplaceAll(yamlError.Error(), "yaml: ", "")
	for _, summary := range []string{"unmarshal errors:\n  ", "construct errors:\n  ", "construct errors: "} {
		message = strings.TrimPrefix(message, summary)
	}
	message = internalTypeName.ReplaceAllString(message, "")
	return errors.New(message)
}

var internalTypeName = regexp.MustCompile(` in type config\.\w+`)
