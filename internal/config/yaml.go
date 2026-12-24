// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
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
}

type rawLog struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"`
}

type rawAgent struct {
	TokenSHA256 string   `yaml:"token_sha256"`
	Sources     []string `yaml:"sources"`
}

type rawEgress struct {
	Default string   `yaml:"default"`
	Allow   []string `yaml:"allow"`
	Deny    []string `yaml:"deny"`
}

// rawCommon holds the fields shared by services and rules.
type rawCommon struct {
	Name             string       `yaml:"name"`
	Agents           *[]string    `yaml:"agents"`
	Target           *string      `yaml:"target"`
	Targets          *[]string    `yaml:"targets"`
	Inject           *[]rawInject `yaml:"inject"`
	PrivateCIDRs     *[]string    `yaml:"private_cidrs"`
	CAFile           *string      `yaml:"ca_file"`
	Methods          *[]string    `yaml:"methods"`
	Paths            *[]string    `yaml:"paths"`
	Git              *rawGit      `yaml:"git"`
	RewriteResponses *bool        `yaml:"rewrite_responses"`
	LogPath          *string      `yaml:"log_path"`
	BroadSecret      *bool        `yaml:"broad_secret"`
}

type rawService struct {
	rawCommon `yaml:",inline"`
	Secret    *string           `yaml:"secret"`
	Secrets   map[string]string `yaml:"secrets"`
	Rules     *[]rawCommon      `yaml:"rules"`
}

type rawInject struct {
	Header        string    `yaml:"header"`
	Query         string    `yaml:"query"`
	Value         *string   `yaml:"value"`
	WSSubprotocol *string   `yaml:"ws_subprotocol"`
	Basic         *rawBasic `yaml:"basic"`
}

type rawBasic struct {
	User     *string `yaml:"user"`
	Password *string `yaml:"password"`
}

type rawGit struct {
	Repos    []string  `yaml:"repos"`
	Fetch    *bool     `yaml:"fetch"`
	PushRefs *[]string `yaml:"push_refs"`
}

// yaml11Bools are plain scalars that YAML 1.1 reads as booleans. They must
// be quoted, so that nobody wonders what they mean.
var yaml11Bools = map[string]bool{
	"y": true, "n": true, "yes": true, "no": true, "on": true, "off": true,
}

// decodeStrict parses one YAML document with the strict rules: no anchors,
// aliases, tags, merge keys or duplicate keys, no YAML 1.1 booleans, no
// unknown fields, exactly one document.
func decodeStrict(data []byte, out any) error {
	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return errors.New("empty configuration")
		}
		return cleanYAMLError(err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("more than one YAML document")
	}
	var problems []string
	checkNode(&doc, &problems)
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "\n"))
	}
	dec = yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil {
		return cleanYAMLError(err)
	}
	return nil
}

func checkNode(n *yaml.Node, problems *[]string) {
	at := func(msg string) { *problems = append(*problems, fmt.Sprintf("line %d: %s", n.Line, msg)) }
	if n.Anchor != "" {
		at("anchors (&) are not allowed")
	}
	if n.Style&yaml.TaggedStyle != 0 {
		at("tags (!) are not allowed")
	}
	switch n.Kind {
	case yaml.AliasNode:
		at("aliases (*) are not allowed; quote patterns that start with \"*\"")
		return
	case yaml.ScalarNode:
		if n.Style == 0 && yaml11Bools[strings.ToLower(n.Value)] {
			at(fmt.Sprintf("ambiguous value %q: use true/false or quote it", n.Value))
		}
	case yaml.MappingNode:
		seen := map[string]bool{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Value == "<<" {
				*problems = append(*problems, fmt.Sprintf("line %d: merge keys (<<) are not allowed", k.Line))
			}
			if seen[k.Value] {
				*problems = append(*problems, fmt.Sprintf("line %d: duplicate key %q", k.Line, k.Value))
			}
			seen[k.Value] = true
		}
	}
	for _, c := range n.Content {
		checkNode(c, problems)
	}
}

// cleanYAMLError drops the "yaml: " prefix and internal type names.
func cleanYAMLError(err error) error {
	s := strings.ReplaceAll(err.Error(), "yaml: ", "")
	s = strings.TrimPrefix(s, "unmarshal errors:\n  ")
	s = typeName.ReplaceAllString(s, "")
	return errors.New(s)
}

var typeName = regexp.MustCompile(` in type config\.\w+`)
