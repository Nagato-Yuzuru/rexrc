package hosts

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/BurntSushi/toml"
	"github.com/google/jsonschema-go/jsonschema"
)

const jsonSchemaDraft202012 = "https://json-schema.org/draft/2020-12/schema"

var updateSchema = flag.Bool("update", false, "rewrite follow-agent/schema.json from the config struct")

func buildSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()

	root, err := jsonschema.For[rawFile](nil)
	if err != nil {
		t.Fatalf("jsonschema.For[rawFile]: %v", err)
	}
	list := root.Properties["hosts"]
	list.Type, list.Types = "array", nil // TOML has no null
	list.Items.MinLength = new(1)
	root.Schema = jsonSchemaDraft202012
	root.Title = "follow-agent hosts"
	root.Description = "Remote Rex servers that may use this Mac's SSH agent."
	return root
}

func renderSchemaJSON(t *testing.T) []byte {
	t.Helper()
	out, err := json.Marshal(buildSchema(t), jsontext.WithIndent("  "))
	if err != nil {
		t.Fatalf("marshaling schema: %v", err)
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
		t.Fatal("follow-agent/schema.json is out of date with internal/hosts; run `go -C follow-agent generate ./...`")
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
		{name: "addresses", toml: `hosts = ["unix:///tmp/lab.sock", "box.ts.net"]`},
		{name: "no hosts", toml: `hosts = []`},
		{name: "blank address", toml: `hosts = [""]`, wantErr: true},
		{name: "not a list", toml: `hosts = "box.ts.net"`, wantErr: true},
		{name: "old rule format", toml: "[[allow]]\nendpoint = \"*.ts.net\"\n", wantErr: true},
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
