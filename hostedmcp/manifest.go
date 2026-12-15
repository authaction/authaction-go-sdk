// Package hostedmcp chooses, in code, which endpoints of your API become
// tools on your AuthAction hosted MCP server, and writes the manifest you
// push from CI with `npx @authaction/cli hosted-mcp sync`.
//
// The rules match the other AuthAction SDKs exactly, so a manifest built in
// any language is accepted the same way.
package hostedmcp

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
)

const (
	// SDKName is recorded in the manifest's source.
	SDKName = "authaction-go-sdk"
	// SDKVersion is recorded in the manifest's source.
	SDKVersion = "0.2.0"
	// MaxTools is the most tools a manifest may have.
	MaxTools = 200

	maxDescription     = 1024
	maxInputProperties = 100
	maxHiddenFields    = 50
	propertyPattern    = `^[a-zA-Z_][a-zA-Z0-9_.-]{0,63}$`
)

var (
	nameRE     = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
	propertyRE = regexp.MustCompile(propertyPattern)
	pathRE     = regexp.MustCompile(`^/(?:[A-Za-z0-9\-._~!$&'()*+,;=:@/]|%[0-9A-Fa-f]{2}|\{[a-zA-Z_][a-zA-Z0-9_.-]{0,63}\})*$`)
	paramRE    = regexp.MustCompile(`\{([^{}]*)\}`)
	catchAllRE = regexp.MustCompile(`\[\[?\.\.\.`)
	bracketRE  = regexp.MustCompile(`\[([^\]/]+)\]`)
	colonRE    = regexp.MustCompile(`:([A-Za-z_][A-Za-z0-9_]*)(\?|\()?`)
	methods    = []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"}
	noBody     = map[string]bool{"GET": true, "HEAD": true, "DELETE": true}
)

// Tool is one endpoint that should become a tool on your hosted MCP server.
// Method and Path come from the route; set them only when registering a
// tool by hand with Registry.Add.
type Tool struct {
	// Name, `^[a-zA-Z0-9_-]{1,64}$`, unique in the manifest.
	Name string `json:"name"`
	// Description shown to the agent. At most 1024 characters.
	Description string `json:"description,omitempty"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	// Input is a JSON Schema with type "object". Every {param} in the path
	// must be a property. Defaults to the path parameters.
	Input map[string]any `json:"input,omitempty"`
	// In says where each non-path input goes: "query" or "body".
	In map[string]string `json:"in,omitempty"`
	// ReadOnly defaults to true for GET and HEAD. Use hostedmcp.Bool.
	ReadOnly *bool `json:"readOnly,omitempty"`
	// Enabled false keeps the endpoint off the hosted server.
	Enabled *bool `json:"enabled,omitempty"`
	// HideResponseFields are removed before the agent sees the result.
	HideResponseFields []string `json:"hideResponseFields,omitempty"`
}

// Bool returns a pointer, for Tool.ReadOnly and Tool.Enabled.
func Bool(v bool) *bool { return &v }

// ManifestTool is one tool in the manifest.
type ManifestTool struct {
	Name               string            `json:"name"`
	Description        *string           `json:"description,omitempty"`
	Method             string            `json:"method"`
	Path               string            `json:"path"`
	Input              map[string]any    `json:"input"`
	In                 map[string]string `json:"in,omitempty"`
	ReadOnly           *bool             `json:"readOnly,omitempty"`
	Enabled            *bool             `json:"enabled,omitempty"`
	HideResponseFields []string          `json:"hideResponseFields,omitempty"`
}

// Source says what built a manifest.
type Source struct {
	SDK        string `json:"sdk"`
	SDKVersion string `json:"sdkVersion"`
	Build      string `json:"build,omitempty"`
}

// Manifest is what `authaction hosted-mcp sync <slug> --manifest <file>` pushes.
type Manifest struct {
	Version int            `json:"version"`
	Source  Source         `json:"source"`
	Tools   []ManifestTool `json:"tools"`
}

// ManifestError is a tool or manifest the hosted MCP server would refuse.
type ManifestError struct {
	Tool    string
	Message string
}

func (e *ManifestError) Error() string {
	if e.Tool != "" {
		return fmt.Sprintf("MCP tool %q: %s", e.Tool, e.Message)
	}
	return e.Message
}

func fail(tool, format string, args ...any) error {
	return &ManifestError{Tool: tool, Message: fmt.Sprintf(format, args...)}
}

// ToMcpPath turns `{id}`, `:id` (gin, echo) and `[id]` parameters into `{id}`.
func ToMcpPath(path, tool string) (string, error) {
	if path == "" {
		return "", fail(tool, "path must be a non-empty string")
	}
	if catchAllRE.MatchString(path) {
		return "", fail(tool, "path %q has a catch-all segment, which cannot be a tool. Add a route for the specific path instead", path)
	}
	out := bracketRE.ReplaceAllString(path, "{$1}")
	var err error
	out = colonRE.ReplaceAllStringFunc(out, func(m string) string {
		sub := colonRE.FindStringSubmatch(m)
		switch sub[2] {
		case "?":
			err = fail(tool, "path %q has an optional parameter \":%s?\". Declare one route per path instead", path, sub[1])
		case "(":
			err = fail(tool, "path %q has a pattern on \":%s\". Use a plain parameter for tool paths", path, sub[1])
		}
		return "{" + sub[1] + "}"
	})
	if err != nil {
		return "", err
	}
	if strings.Contains(out, "*") {
		return "", fail(tool, "path %q has a wildcard, which cannot be a tool", path)
	}
	if !strings.HasPrefix(out, "/") {
		out = "/" + out
	}
	// A trailing slash is kept: some frameworks route on it.
	return out, nil
}

// PathParams lists the {param} names in a path, in order.
func PathParams(path string) []string {
	var names []string
	for _, m := range paramRE.FindAllStringSubmatch(path, -1) {
		names = append(names, m[1])
	}
	return names
}

func validatePath(path, tool string) error {
	if !pathRE.MatchString(path) {
		return fail(tool, "path %q must start with \"/\" and use only URL path characters and {name} parameters", path)
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == "." || seg == ".." {
			return fail(tool, "path %q cannot contain \".\" or \"..\" segments", path)
		}
	}
	seen := map[string]bool{}
	for _, p := range PathParams(path) {
		if seen[p] {
			return fail(tool, "path parameter {%s} appears more than once", p)
		}
		seen[p] = true
	}
	return nil
}

func deriveInput(params []string) map[string]any {
	props := map[string]any{}
	for _, p := range params {
		props[p] = map[string]any{"type": "string"}
	}
	out := map[string]any{"type": "object", "properties": props}
	if len(params) > 0 {
		req := make([]any, len(params))
		for i, p := range params {
			req[i] = p
		}
		out["required"] = req
	}
	return out
}

func validateInput(input map[string]any, params []string, tool string) (map[string]any, error) {
	if input["type"] != "object" {
		return nil, fail(tool, "input must be a JSON Schema with type \"object\"")
	}
	props := map[string]any{}
	if raw, ok := input["properties"]; ok && raw != nil {
		p, ok := raw.(map[string]any)
		if !ok {
			return nil, fail(tool, "input.properties must be an object")
		}
		props = p
	}
	if len(props) > maxInputProperties {
		return nil, fail(tool, "input has %d properties; at most %d are allowed", len(props), maxInputProperties)
	}
	names := make([]string, 0, len(props))
	for n := range props {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if !propertyRE.MatchString(n) {
			return nil, fail(tool, "input property %q must match %s", n, propertyPattern)
		}
	}
	for _, p := range params {
		if _, ok := props[p]; !ok {
			return nil, fail(tool, "path parameter {%s} is missing from input.properties", p)
		}
	}
	if raw, ok := input["required"]; ok && raw != nil {
		bad := false
		switch req := raw.(type) {
		case []string:
		case []any:
			for _, r := range req {
				if _, ok := r.(string); !ok {
					bad = true
				}
			}
		default:
			bad = true
		}
		if bad {
			return nil, fail(tool, "input.required must be an array of property names")
		}
	}
	return input, nil
}

func validateIn(in map[string]string, method string, input map[string]any, params []string, tool string) (map[string]string, error) {
	props, _ := input["properties"].(map[string]any)
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := map[string]string{}
	for _, key := range keys {
		loc := in[key]
		if loc != "query" && loc != "body" {
			return nil, fail(tool, "\"in.%s\" must be \"query\" or \"body\"", key)
		}
		if _, ok := props[key]; !ok {
			return nil, fail(tool, "\"in.%s\" is not an input property", key)
		}
		for _, p := range params {
			if p == key {
				return nil, fail(tool, "\"in.%s\" is a path parameter and is always sent in the path", key)
			}
		}
		if loc == "body" && noBody[method] {
			return nil, fail(tool, "%s cannot send %q in the body", method, key)
		}
		out[key] = loc
	}
	return out, nil
}

// NormalizeTool validates one tool and returns it in manifest form.
func NormalizeTool(t Tool, index int) (ManifestTool, error) {
	label := t.Name
	if label == "" {
		label = fmt.Sprintf("#%d", index+1)
	}
	if t.Name == "" {
		return ManifestTool{}, fail(label, "name is required")
	}
	if !nameRE.MatchString(t.Name) {
		return ManifestTool{}, fail(label, "name must be 1 to 64 letters, digits, \"_\" or \"-\"")
	}
	method := strings.ToUpper(t.Method)
	supported := false
	for _, m := range methods {
		supported = supported || m == method
	}
	if !supported {
		return ManifestTool{}, fail(label, "method %q is not supported; use one of %s", t.Method, strings.Join(methods, ", "))
	}
	path, err := ToMcpPath(t.Path, label)
	if err != nil {
		return ManifestTool{}, err
	}
	if err := validatePath(path, label); err != nil {
		return ManifestTool{}, err
	}
	params := PathParams(path)
	out := ManifestTool{Name: t.Name, Method: method, Path: path}
	if t.Description != "" {
		if len([]rune(t.Description)) > maxDescription {
			return ManifestTool{}, fail(label, "description is longer than %d characters", maxDescription)
		}
		d := t.Description
		out.Description = &d
	}
	if t.Input == nil {
		out.Input = deriveInput(params)
	} else if out.Input, err = validateInput(t.Input, params, label); err != nil {
		return ManifestTool{}, err
	}
	if t.In != nil {
		if out.In, err = validateIn(t.In, method, out.Input, params, label); err != nil {
			return ManifestTool{}, err
		}
	}
	out.ReadOnly, out.Enabled = t.ReadOnly, t.Enabled
	if t.HideResponseFields != nil {
		for _, f := range t.HideResponseFields {
			if f == "" {
				return ManifestTool{}, fail(label, "hideResponseFields must be an array of field names")
			}
		}
		if len(t.HideResponseFields) > maxHiddenFields {
			return ManifestTool{}, fail(label, "hideResponseFields has %d entries; at most %d are allowed", len(t.HideResponseFields), maxHiddenFields)
		}
		out.HideResponseFields = append([]string{}, t.HideResponseFields...)
	}
	return out, nil
}

func defaultBuild() string {
	for _, k := range []string{"AUTHACTION_BUILD_ID", "VERCEL_GIT_COMMIT_SHA", "GITHUB_SHA"} {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return ""
}

// BuildManifest validates tools and returns a version 1 manifest. An empty
// build falls back to AUTHACTION_BUILD_ID, VERCEL_GIT_COMMIT_SHA or GITHUB_SHA.
func BuildManifest(tools []Tool, build string) (*Manifest, error) {
	if len(tools) > MaxTools {
		return nil, fail("", "manifest has %d tools; at most %d are allowed", len(tools), MaxTools)
	}
	names := map[string]bool{}
	out := make([]ManifestTool, 0, len(tools))
	for i, t := range tools {
		mt, err := NormalizeTool(t, i)
		if err != nil {
			return nil, err
		}
		if names[mt.Name] {
			return nil, fail(mt.Name, "name is used by more than one tool")
		}
		names[mt.Name] = true
		out = append(out, mt)
	}
	if build == "" {
		build = defaultBuild()
	}
	return &Manifest{Version: 1, Source: Source{SDK: SDKName, SDKVersion: SDKVersion, Build: build}, Tools: out}, nil
}
