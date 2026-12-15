package authactiongin

import (
	"strings"
	"testing"

	"github.com/authaction/authaction-go-sdk/hostedmcp"
	"github.com/gin-gonic/gin"
)

func TestGinToolsComeFromTheRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	reg := hostedmcp.NewRegistry()
	r := gin.New()
	getOrder := func(c *gin.Context) {}
	refund := func(c *gin.Context) {}
	health := func(c *gin.Context) {}
	v1 := r.Group("/v1")
	v1.GET("/orders/:id", Tool(reg, hostedmcp.Tool{Name: "getOrder", HideResponseFields: []string{"card"}}, getOrder))
	v1.POST("/orders/:id/refund", RequireAuthStub, Tool(reg, hostedmcp.Tool{Name: "refund"}, refund))
	r.GET("/health", health)
	CollectTools(reg, r)

	m, err := reg.Manifest("b")
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, tool := range m.Tools {
		got = append(got, tool.Method+" "+tool.Path+" "+tool.Name)
	}
	if strings.Join(got, "|") != "GET /v1/orders/{id} getOrder|POST /v1/orders/{id}/refund refund" {
		t.Fatalf("got %v", got)
	}
}

func RequireAuthStub(c *gin.Context) { c.Next() }

func TestGinRefusesAMarkedHandlerThatIsNotARoute(t *testing.T) {
	gin.SetMode(gin.TestMode)
	reg := hostedmcp.NewRegistry()
	r := gin.New()
	marked := Tool(reg, hostedmcp.Tool{Name: "orphan"}, func(c *gin.Context) {})
	r.GET("/x", marked, func(c *gin.Context) {}) // not the last handler
	CollectTools(reg, r)
	if _, err := reg.Manifest(""); err == nil || !strings.Contains(err.Error(), "not the last handler") {
		t.Fatalf("got %v", err)
	}
}

func TestGinRefusesWildcards(t *testing.T) {
	gin.SetMode(gin.TestMode)
	reg := hostedmcp.NewRegistry()
	r := gin.New()
	r.GET("/files/*path", Tool(reg, hostedmcp.Tool{Name: "files"}, func(c *gin.Context) {}))
	CollectTools(reg, r)
	if _, err := reg.Manifest(""); err == nil || !strings.Contains(err.Error(), "wildcard") {
		t.Fatalf("got %v", err)
	}
}
