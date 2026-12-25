// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// TestSchemaMatchesLoader keeps schema.json in step with the loader: every
// field the loader accepts is in the schema and vice versa.
func TestSchemaMatchesLoader(test *testing.T) {
	data, readError := os.ReadFile("../../schema.json")
	if readError != nil {
		test.Fatal(readError)
	}
	var schema map[string]any
	if decodeError := json.Unmarshal(data, &schema); decodeError != nil {
		test.Fatalf("schema.json is not valid JSON: %v", decodeError)
	}
	definitions := schema["$defs"].(map[string]any)
	properties := func(node map[string]any) []string {
		var names []string
		for name := range node["properties"].(map[string]any) {
			names = append(names, name)
		}
		slices.Sort(names)
		return names
	}
	topLevel := properties(schema)
	topLevelProperties := schema["properties"].(map[string]any)
	agent := properties(topLevelProperties["agents"].(map[string]any)["additionalProperties"].(map[string]any))
	checks := []struct {
		name     string
		schema   []string
		yamlType reflect.Type
	}{
		{"top level", topLevel, reflect.TypeFor[rawConfig]()},
		{"listen", properties(topLevelProperties["listen"].(map[string]any)), reflect.TypeFor[rawListen]()},
		{"log", properties(topLevelProperties["log"].(map[string]any)), reflect.TypeFor[rawLog]()},
		{"agent", agent, reflect.TypeFor[rawAgent]()},
		{"egress", properties(topLevelProperties["egress"].(map[string]any)), reflect.TypeFor[rawEgress]()},
		{"egress of an agent", properties(topLevelProperties["egress"].(map[string]any)["properties"].(map[string]any)["agents"].(map[string]any)["additionalProperties"].(map[string]any)), reflect.TypeFor[rawAgentEgress]()},
		{"service", properties(definitions["service"].(map[string]any)), reflect.TypeFor[rawService]()},
		{"rule", properties(definitions["rule"].(map[string]any)), reflect.TypeFor[rawCommon]()},
		{"inject", properties(definitions["inject"].(map[string]any)), reflect.TypeFor[rawInject]()},
		{"git", properties(definitions["git"].(map[string]any)), reflect.TypeFor[rawGit]()},
	}
	for _, check := range checks {
		fields := yamlFields(check.yamlType)
		if !slices.Equal(fields, check.schema) {
			test.Errorf("%s: loader %v, schema %v", check.name, fields, check.schema)
		}
	}
}

func yamlFields(structType reflect.Type) []string {
	var names []string
	for field := range structType.Fields() {
		tag := field.Tag.Get("yaml")
		if strings.Contains(tag, "inline") {
			names = append(names, yamlFields(field.Type)...)
			continue
		}
		names = append(names, strings.Split(tag, ",")[0])
	}
	slices.Sort(names)
	return names
}
