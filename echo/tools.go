package authactionecho

import (
	"github.com/authaction/authaction-go-sdk/hostedmcp"
	"github.com/labstack/echo/v4"
)

// Tool records a registered route as a tool of your hosted MCP server and
// returns the route:
//
//	tools := hostedmcp.NewRegistry()
//	authactionecho.Tool(tools, e.GET("/orders/:id", getOrder), hostedmcp.Tool{Name: "getOrder"})
//	tools.ExportIfRequested()
func Tool(reg *hostedmcp.Registry, route *echo.Route, t hostedmcp.Tool) *echo.Route {
	if t.Method == "" {
		t.Method = route.Method
	}
	if t.Path == "" {
		t.Path = route.Path
	}
	reg.Add(t)
	return route
}
