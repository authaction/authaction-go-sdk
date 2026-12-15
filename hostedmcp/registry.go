package hostedmcp

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
)

// ExportEnv names the environment variable that makes ExportIfRequested
// write the manifest to the file it names and exit.
const ExportEnv = "AUTHACTION_MCP_EXPORT"

// Registry collects the tools of one app. Mark routes as you register them
// (see HandleFunc, and the gin and echo packages), then build the manifest.
type Registry struct {
	mu      sync.Mutex
	tools   []Tool
	pending []func() ([]Tool, error)
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry { return &Registry{} }

// Add records a tool. Method and Path must be set.
func (r *Registry) Add(t Tool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tools = append(r.tools, t)
}

// Defer records tools a framework can only list once all routes are
// registered (gin). Called by Tools and Manifest.
func (r *Registry) Defer(collect func() ([]Tool, error)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pending = append(r.pending, collect)
}

// HandleFunc registers handler on mux for a Go 1.22 pattern such as
// "GET /orders/{id}", and records it as a tool.
func (r *Registry) HandleFunc(mux *http.ServeMux, pattern string, t Tool, handler http.HandlerFunc) {
	mux.HandleFunc(pattern, handler)
	method, path, ok := strings.Cut(pattern, " ")
	if !ok {
		// No method in the pattern: the tool must say it.
		method, path = t.Method, pattern
	}
	if i := strings.Index(path, "/"); i > 0 {
		path = path[i:] // drop a host in the pattern
	}
	if t.Method == "" {
		t.Method = method
	}
	if t.Path == "" {
		t.Path = strings.ReplaceAll(path, "{$}", "")
	}
	r.Add(t)
}

// Tools returns every recorded tool, in registration order.
func (r *Registry) Tools() ([]Tool, error) {
	r.mu.Lock()
	tools := append([]Tool{}, r.tools...)
	pending := append([]func() ([]Tool, error){}, r.pending...)
	r.mu.Unlock()
	for _, collect := range pending {
		more, err := collect()
		if err != nil {
			return nil, err
		}
		tools = append(tools, more...)
	}
	return tools, nil
}

// Manifest validates the recorded tools and returns the manifest.
func (r *Registry) Manifest(build string) (*Manifest, error) {
	tools, err := r.Tools()
	if err != nil {
		return nil, err
	}
	return BuildManifest(tools, build)
}

// WriteManifest writes the manifest as indented JSON.
func (r *Registry) WriteManifest(w io.Writer, build string) error {
	m, err := r.Manifest(build)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(m)
}

// ExportIfRequested writes the manifest and exits when AUTHACTION_MCP_EXPORT
// names a file. Call it after registering routes and before serving:
//
//	AUTHACTION_MCP_EXPORT=mcp-manifest.json go run .
//
// It exits 1 with the reason when a tool is invalid.
func (r *Registry) ExportIfRequested() {
	path := os.Getenv(ExportEnv)
	if path == "" {
		return
	}
	if err := r.exportTo(path); err != nil {
		fmt.Fprintf(os.Stderr, "authaction-mcp: %v\n", err)
		os.Exit(1)
	}
	os.Exit(0)
}

func (r *Registry) exportTo(path string) error {
	m, err := r.Manifest("")
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "authaction-mcp: wrote %d tools to %s\n", len(m.Tools), path)
	return nil
}
