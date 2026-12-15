package authactiongin

import (
	"fmt"
	"reflect"
	"sync"

	"github.com/authaction/authaction-go-sdk/hostedmcp"
	"github.com/gin-gonic/gin"
)

var (
	marksMu sync.Mutex
	marks   = map[*hostedmcp.Registry]map[uintptr]hostedmcp.Tool{}
)

// Tool marks a handler as a tool of your hosted MCP server and returns it
// unchanged. Method and path come from the route:
//
//	tools := hostedmcp.NewRegistry()
//	r.GET("/orders/:id", authactiongin.Tool(tools, hostedmcp.Tool{Name: "getOrder"}, getOrder))
//	authactiongin.CollectTools(tools, r)
//	tools.ExportIfRequested()
func Tool(reg *hostedmcp.Registry, t hostedmcp.Tool, handler gin.HandlerFunc) gin.HandlerFunc {
	marksMu.Lock()
	defer marksMu.Unlock()
	if marks[reg] == nil {
		marks[reg] = map[uintptr]hostedmcp.Tool{}
	}
	marks[reg][reflect.ValueOf(handler).Pointer()] = t
	return handler
}

// CollectTools records, once the engine's routes are registered, every
// route whose last handler was marked with Tool.
func CollectTools(reg *hostedmcp.Registry, engine *gin.Engine) {
	reg.Defer(func() ([]hostedmcp.Tool, error) {
		marksMu.Lock()
		marked := marks[reg]
		marksMu.Unlock()
		var out []hostedmcp.Tool
		used := map[uintptr]bool{}
		for _, route := range engine.Routes() {
			ptr := reflect.ValueOf(route.HandlerFunc).Pointer()
			t, ok := marked[ptr]
			if !ok {
				continue
			}
			used[ptr] = true
			if t.Method == "" {
				t.Method = route.Method
			}
			if t.Path == "" {
				t.Path = route.Path
			}
			out = append(out, t)
		}
		for ptr, t := range marked {
			if !used[ptr] {
				return nil, fmt.Errorf("hosted MCP tool %q is not the last handler of any route", t.Name)
			}
		}
		return out, nil
	})
}
