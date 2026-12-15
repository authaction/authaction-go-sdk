package hostedmcp

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

// The shared hosted MCP manifest cases: every AuthAction SDK must agree.
type cases struct {
	Tools []struct {
		Name       string          `json:"name"`
		Definition json.RawMessage `json:"definition"`
		Expected   json.RawMessage `json:"expected"`
		Error      string          `json:"error"`
	} `json:"tools"`
	Manifests []struct {
		Name        string            `json:"name"`
		Definitions []json.RawMessage `json:"definitions"`
		Build       string            `json:"build"`
		Expected    *struct {
			Version int `json:"version"`
			Source  struct {
				Build string `json:"build"`
			} `json:"source"`
			Tools json.RawMessage `json:"tools"`
		} `json:"expected"`
		Error string `json:"error"`
	} `json:"manifests"`
}

func loadCases(t *testing.T) cases {
	t.Helper()
	data, err := os.ReadFile("testdata/hosted-mcp-manifest-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var c cases
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func decodeTool(t *testing.T, raw json.RawMessage) Tool {
	t.Helper()
	var tool Tool
	if err := json.Unmarshal(raw, &tool); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	return tool
}

// asJSON compares through JSON, as the server sees the manifest.
func asJSON(t *testing.T, v any) any {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSharedToolCases(t *testing.T) {
	for _, c := range loadCases(t).Tools {
		c := c
		t.Run(c.Name, func(t *testing.T) {
			m, err := BuildManifest([]Tool{decodeTool(t, c.Definition)}, "b1")
			if c.Error != "" {
				if err == nil || !strings.Contains(err.Error(), c.Error) {
					t.Fatalf("want error containing %q, got %v", c.Error, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var want any
			_ = json.Unmarshal(c.Expected, &want)
			if got := asJSON(t, m.Tools[0]); !reflect.DeepEqual(got, want) {
				t.Fatalf("got %v\nwant %v", got, want)
			}
		})
	}
}

func TestSharedManifestCases(t *testing.T) {
	for _, c := range loadCases(t).Manifests {
		c := c
		t.Run(c.Name, func(t *testing.T) {
			var tools []Tool
			for _, d := range c.Definitions {
				tools = append(tools, decodeTool(t, d))
			}
			m, err := BuildManifest(tools, c.Build)
			if c.Error != "" {
				if err == nil || !strings.Contains(err.Error(), c.Error) {
					t.Fatalf("want error containing %q, got %v", c.Error, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var want any
			_ = json.Unmarshal(c.Expected.Tools, &want)
			if m.Version != c.Expected.Version || m.Source.Build != c.Expected.Source.Build || m.Source.SDK != SDKName {
				t.Fatalf("source: %+v", m.Source)
			}
			if got := asJSON(t, m.Tools); !reflect.DeepEqual(got, want) {
				t.Fatalf("got %v\nwant %v", got, want)
			}
		})
	}
}

func TestBuildFromEnvironment(t *testing.T) {
	t.Setenv("AUTHACTION_BUILD_ID", "")
	t.Setenv("VERCEL_GIT_COMMIT_SHA", "")
	t.Setenv("GITHUB_SHA", "abc123")
	m, err := BuildManifest(nil, "")
	if err != nil || m.Source.Build != "abc123" {
		t.Fatalf("%v %+v", err, m)
	}
	if string(mustJSON(t, m.Tools)) != "[]" {
		t.Fatalf("tools must encode as [], got %s", mustJSON(t, m.Tools))
	}
}

func mustJSON(t *testing.T, v any) []byte {
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
