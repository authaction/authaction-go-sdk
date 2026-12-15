package authactionecho

import (
	"testing"

	"github.com/authaction/authaction-go-sdk/hostedmcp"
	"github.com/labstack/echo/v4"
)

func TestEchoToolRecordsTheRoute(t *testing.T) {
	reg := hostedmcp.NewRegistry()
	e := echo.New()
	h := func(c echo.Context) error { return nil }
	Tool(reg, e.Group("/v1").GET("/orders/:id", h), hostedmcp.Tool{Name: "getOrder"})
	e.GET("/health", h)
	m, err := reg.Manifest("")
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Tools) != 1 || m.Tools[0].Method != "GET" || m.Tools[0].Path != "/v1/orders/{id}" {
		t.Fatalf("%+v", m.Tools)
	}
}
