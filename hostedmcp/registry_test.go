package hostedmcp

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestHandleFuncRecordsMethodAndPath(t *testing.T) {
	reg := NewRegistry()
	mux := http.NewServeMux()
	noop := func(http.ResponseWriter, *http.Request) {}
	reg.HandleFunc(mux, "GET /orders/{id}", Tool{Name: "getOrder", Description: "Get one order"}, noop)
	reg.HandleFunc(mux, "POST /orders/{$}", Tool{Name: "createOrder", ReadOnly: Bool(false)}, noop)
	reg.HandleFunc(mux, "/legacy", Tool{Name: "legacy", Method: "GET"}, noop)
	reg.Add(Tool{Name: "byHand", Method: "DELETE", Path: "/orders/:id"})

	var buf bytes.Buffer
	if err := reg.WriteManifest(&buf, "b2"); err != nil {
		t.Fatal(err)
	}
	var m Manifest
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, tool := range m.Tools {
		got = append(got, tool.Method+" "+tool.Path+" "+tool.Name)
	}
	want := []string{"GET /orders/{id} getOrder", "POST /orders/ createOrder", "GET /legacy legacy", "DELETE /orders/{id} byHand"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %v", got)
	}
	if m.Source.Build != "b2" || *m.Tools[1].ReadOnly {
		t.Fatalf("%+v", m)
	}
}

func TestInvalidToolStopsTheManifest(t *testing.T) {
	reg := NewRegistry()
	reg.Add(Tool{Name: "bad name", Method: "GET", Path: "/x"})
	if _, err := reg.Manifest(""); err == nil || !strings.Contains(err.Error(), "name must be") {
		t.Fatalf("got %v", err)
	}
}

// ExportIfRequested exits the process, so it runs in a child.
func TestExportIfRequested(t *testing.T) {
	if os.Getenv("HOSTEDMCP_CHILD") != "" {
		reg := NewRegistry()
		reg.Add(Tool{Name: os.Getenv("HOSTEDMCP_CHILD"), Method: "GET", Path: "/a"})
		reg.ExportIfRequested()
		os.Exit(3) // not reached when exporting
	}
	out := filepath.Join(t.TempDir(), "m.json")
	run := func(name, file string) (int, string) {
		cmd := exec.Command(os.Args[0], "-test.run=TestExportIfRequested")
		cmd.Env = append(os.Environ(), "HOSTEDMCP_CHILD="+name, ExportEnv+"="+file)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		err := cmd.Run()
		code := 0
		if exit, ok := err.(*exec.ExitError); ok {
			code = exit.ExitCode()
		}
		return code, stderr.String()
	}
	if code, msg := run("ok", out); code != 0 || !strings.Contains(msg, "wrote 1 tools") {
		t.Fatalf("exit %d: %s", code, msg)
	}
	data, _ := os.ReadFile(out)
	if !strings.Contains(string(data), `"name": "ok"`) {
		t.Fatalf("manifest: %s", data)
	}
	if code, msg := run("bad name", out); code != 1 || !strings.Contains(msg, "name must be") {
		t.Fatalf("exit %d: %s", code, msg)
	}
	if code, _ := run("ok", ""); code != 3 {
		t.Fatalf("without %s the app must keep running, got exit %d", ExportEnv, code)
	}
}
