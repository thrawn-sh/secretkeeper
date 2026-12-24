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
func TestSchemaMatchesLoader(t *testing.T) {
	data, err := os.ReadFile("../../schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatalf("schema.json is not valid JSON: %v", err)
	}
	defs := schema["$defs"].(map[string]any)
	props := func(node map[string]any) []string {
		var out []string
		for k := range node["properties"].(map[string]any) {
			out = append(out, k)
		}
		slices.Sort(out)
		return out
	}
	top := props(schema)
	agent := props(schema["properties"].(map[string]any)["agents"].(map[string]any)["additionalProperties"].(map[string]any))
	checks := []struct {
		name   string
		schema []string
		typ    reflect.Type
	}{
		{"top level", top, reflect.TypeFor[rawConfig]()},
		{"listen", props(schema["properties"].(map[string]any)["listen"].(map[string]any)), reflect.TypeFor[rawListen]()},
		{"log", props(schema["properties"].(map[string]any)["log"].(map[string]any)), reflect.TypeFor[rawLog]()},
		{"agent", agent, reflect.TypeFor[rawAgent]()},
		{"egress", props(schema["properties"].(map[string]any)["egress"].(map[string]any)), reflect.TypeFor[rawEgress]()},
		{"service", props(defs["service"].(map[string]any)), reflect.TypeFor[rawService]()},
		{"rule", props(defs["rule"].(map[string]any)), reflect.TypeFor[rawCommon]()},
		{"inject", props(defs["inject"].(map[string]any)), reflect.TypeFor[rawInject]()},
		{"git", props(defs["git"].(map[string]any)), reflect.TypeFor[rawGit]()},
	}
	for _, c := range checks {
		fields := yamlFields(c.typ)
		if !slices.Equal(fields, c.schema) {
			t.Errorf("%s: loader %v, schema %v", c.name, fields, c.schema)
		}
	}
}

func yamlFields(t reflect.Type) []string {
	var out []string
	for f := range t.Fields() {
		tag := f.Tag.Get("yaml")
		if strings.Contains(tag, "inline") {
			out = append(out, yamlFields(f.Type)...)
			continue
		}
		out = append(out, strings.Split(tag, ",")[0])
	}
	slices.Sort(out)
	return out
}
