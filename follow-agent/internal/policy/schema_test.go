package policy

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/BurntSushi/toml"
	"github.com/google/jsonschema-go/jsonschema"
)

const jsonSchemaDraft202012 = "https://json-schema.org/draft/2020-12/schema"

var updateSchema = flag.Bool("update", false, "rewrite follow-agent/schema.json from policy structs")

func buildRuleSchema(t *testing.T, requireEndpoint bool) *jsonschema.Schema {
	t.Helper()

	s, err := jsonschema.For[rawRule](nil)
	if err != nil {
		t.Fatalf("jsonschema.For[rawRule]: %v", err)
	}
	for _, prop := range s.Properties {
		prop.MinLength = new(1)
	}
	if requireEndpoint {
		s.Required = []string{"endpoint"}
	} else {
		s.AnyOf = []*jsonschema.Schema{
			{Required: []string{"endpoint"}},
			{Required: []string{"host_id"}},
		}
	}
	return s
}

func buildSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()

	denyRuleSchema := buildRuleSchema(t, false)

	root, err := jsonschema.For[rawFile](&jsonschema.ForOptions{
		TypeSchemas: map[reflect.Type]*jsonschema.Schema{
			reflect.TypeFor[rawRule](): denyRuleSchema,
		},
	})
	if err != nil {
		t.Fatalf("jsonschema.For[rawFile]: %v", err)
	}
	root.Properties["allow"].Items = buildRuleSchema(t, true)
	root.Properties["devices"].AdditionalProperties.Properties["allow"].Items = buildRuleSchema(t, true)
	root.Schema = jsonSchemaDraft202012
	root.Title = "follow-agent policy"
	root.Description = "Allow and deny rules controlling which remote Rex servers may receive this Mac's forwarded SSH agent."
	return root
}

func renderSchemaJSON(t *testing.T) []byte {
	t.Helper()
	out, err := json.Marshal(buildSchema(t), jsontext.WithIndent("  "))
	if err != nil {
		t.Fatalf("marshaling policy schema: %v", err)
	}
	return append(out, '\n')
}

func canonicalizeJSON(t *testing.T, raw []byte) []byte {
	t.Helper()
	val := jsontext.Value(bytes.Clone(raw))
	if err := val.Canonicalize(); err != nil {
		t.Fatalf("Canonicalize JSON: %v", err)
	}
	return val
}

func TestCommittedSchemaMatchesCode(t *testing.T) {
	t.Parallel()

	schemaPath := filepath.Join("..", "..", "schema.json")
	generated := renderSchemaJSON(t)
	if *updateSchema {
		if err := os.WriteFile(schemaPath, generated, 0o644); err != nil {
			t.Fatalf("writing %s: %v", schemaPath, err)
		}
		return
	}

	committed, err := os.ReadFile(schemaPath)
	if err != nil {
		t.Fatalf("reading committed %s: %v", schemaPath, err)
	}
	if !bytes.Equal(canonicalizeJSON(t, generated), canonicalizeJSON(t, committed)) {
		t.Fatal("follow-agent/schema.json is out of date with internal/policy; run `go -C follow-agent generate ./...`")
	}
}

func TestSchemaValidatesTOMLDocuments(t *testing.T) {
	t.Parallel()

	resolved, err := buildSchema(t).Resolve(nil)
	if err != nil {
		t.Fatalf("Schema.Resolve: %v", err)
	}

	tests := []struct {
		name    string
		toml    string
		wantErr bool
	}{
		{
			name: "valid top-level and device rules",
			toml: `
[[allow]]
endpoint = "*.tail43b480.ts.net"
account = "yuzuru"

[devices."Work-MBP"]
deny = [
  { host_id = "0e9d6c1f-4a3b-4a52-9c85-2f6d3f6f2f10" },
]
`,
			wantErr: false,
		},
		{
			name: "allow with only host_id fails required endpoint",
			toml: `
[[allow]]
host_id = "0e9d6c1f-4a3b-4a52-9c85-2f6d3f6f2f10"
`,
			wantErr: true,
		},
		{
			name: "device allow with only host_id fails required endpoint",
			toml: `
[devices."Work-MBP"]
allow = [
  { host_id = "0e9d6c1f-4a3b-4a52-9c85-2f6d3f6f2f10" },
]
`,
			wantErr: true,
		},
		{
			name: "deny with only host_id succeeds",
			toml: `
[[deny]]
host_id = "0e9d6c1f-4a3b-4a52-9c85-2f6d3f6f2f10"
`,
			wantErr: false,
		},
		{
			name: "account without endpoint or host_id fails anyOf",
			toml: `
[[deny]]
account = "yuzuru"
`,
			wantErr: true,
		},
		{
			name: "empty endpoint fails minLength",
			toml: `
[[allow]]
endpoint = ""
`,
			wantErr: true,
		},
		{
			name: "unknown field fails additionalProperties",
			toml: `
[[allow]]
endpiont = "*.tail43b480.ts.net"
`,
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var doc map[string]any
			if _, decErr := toml.Decode(tc.toml, &doc); decErr != nil {
				t.Fatalf("toml.Decode: %v", decErr)
			}
			valErr := resolved.Validate(doc)
			if (valErr != nil) != tc.wantErr {
				t.Fatalf("Validate error = %v, wantErr = %v", valErr, tc.wantErr)
			}
		})
	}
}
