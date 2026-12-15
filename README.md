# authaction-go-sdk

AuthAction JWT verification SDK for Go. Works with **net/http**, **Gin**, **Echo**, and any other Go HTTP framework.

## Installation

```bash
go get github.com/authaction/authaction-go-sdk
```

## Quick start

```go
import authaction "github.com/authaction/authaction-go-sdk"

client, err := authaction.New(authaction.Config{
    Domain:   "your-tenant.eu.authaction.com",
    Audience: "https://api.your-app.com",
})
if err != nil {
    log.Fatal(err)
}

payload, err := client.VerifyToken(ctx, tokenString)
if err != nil {
    log.Fatal(err)
}
fmt.Println(payload.Sub)
```

## net/http middleware

```go
mux := http.NewServeMux()
mux.Handle("/api/", client.Middleware()(apiHandler))
http.ListenAndServe(":8080", mux)

func apiHandler(w http.ResponseWriter, r *http.Request) {
    payload, _ := authaction.TokenFromContext(r.Context())
    fmt.Fprintln(w, payload.Sub)
}
```

## Gin

```go
r := gin.Default()
r.Use(authaction.GinMiddleware(client))

r.GET("/protected", func(c *gin.Context) {
    payload, _ := authaction.TokenFromGin(c)
    c.JSON(200, gin.H{"sub": payload.Sub})
})
```

## Echo

```go
e := echo.New()
e.Use(authaction.EchoMiddleware(client))

e.GET("/protected", func(c echo.Context) error {
    payload, _ := authaction.TokenFromEcho(c)
    return c.JSON(200, map[string]string{"sub": payload.Sub})
})
```

## Hosted MCP: choose endpoints in code

AuthAction can host an MCP server for your API. Record the endpoints
agents may call; everything else stays private.

```go
import (
    "github.com/authaction/authaction-go-sdk/hostedmcp"
    authactiongin "github.com/authaction/authaction-go-sdk/gin"
    authactionecho "github.com/authaction/authaction-go-sdk/echo"
)

tools := hostedmcp.NewRegistry()

// net/http (Go 1.22 patterns)
tools.HandleFunc(mux, "GET /orders/{id}", hostedmcp.Tool{Name: "getOrder", Description: "Get one order"}, getOrder)

// Gin: wrap the route's last handler, then collect once routes are registered
r.GET("/orders/:id", authactiongin.Tool(tools, hostedmcp.Tool{Name: "getOrder"}, getOrder))
authactiongin.CollectTools(tools, r)

// Echo: pass the route
authactionecho.Tool(tools, e.POST("/orders", createOrder), hostedmcp.Tool{
    Name:  "createOrder",
    Input: map[string]any{"type": "object", "properties": map[string]any{"item": map[string]any{"type": "string"}}},
})

tools.ExportIfRequested() // after routes, before serving
```

`hostedmcp.Tool` also takes `ReadOnly` and `Enabled` (use `hostedmcp.Bool`),
`HideResponseFields`, and `In` (`map[string]string{"field": "query"}`).

Write the manifest at build time and push it from CI:

```bash
AUTHACTION_MCP_EXPORT=mcp-manifest.json go run .
npx @authaction/cli hosted-mcp sync orders --manifest mcp-manifest.json
```

## Login bridge: hosted MCP with your own login

When your API sits behind your own login rather than an OpenID provider,
add a login bridge: routes in your app that sign the person in with the
login you already have and hand AuthAction the credential your API
already accepts. Nothing changes in your API.

```go
bridge, err := authaction.NewLoginBridge(authaction.LoginBridgeConfig{
    Domain:        "acme.eu.authaction.com",          // your AuthAction tenant
    Issuer:        "https://app.example.com",         // add as a trusted issuer
    PrivateKeyPEM: os.Getenv("BRIDGE_PRIVATE_KEY"),   // RSA
    TokenURL:      "https://app.example.com/authaction/token",
    RevokeURL:     "https://app.example.com/authaction/revoke", // optional
})

mux.Handle("GET /authaction/authorize", requireLogin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    req, err := bridge.ParseAuthorize(r.URL.Query())
    if err != nil {
        http.Error(w, err.Error(), http.StatusBadRequest)
        return
    }
    u := currentUser(r)
    to, _ := bridge.CompleteAuthorize(req, authaction.BridgeUser{Sub: u.ID, Email: u.Email, EmailVerified: u.EmailVerified})
    http.Redirect(w, r, to, http.StatusFound)
})))
mux.Handle("POST /authaction/token", bridge.TokenHandler(authaction.BridgeHandlers{
    Issue:   apiTokens.Issue,   // your API's credential
    Refresh: apiTokens.Refresh, // nil when the token is no longer valid
}))
mux.Handle("POST /authaction/revoke", bridge.RevokeHandler(apiTokens.Revoke))
mux.Handle("GET /.well-known/jwks.json", bridge.JWKSHandler())
```

Then in AuthAction add the trusted issuer (your issuer and JWKS URL), a
login bridge connection with your URLs, and pick the connection on your
hosted MCP server.

Every call to your token and revoke routes is signed by your AuthAction
tenant's key, so there is no shared secret. Sign-in uses PKCE. The bridge
keeps no state, so it runs on serverless functions; to also refuse a code
used twice, set `UseOnce` backed by your store.

## Error handling

```go
payload, err := client.VerifyToken(ctx, tokenString)
switch {
case errors.Is(err, authaction.ErrTokenExpired):
    // token expired
case errors.Is(err, authaction.ErrTokenMissing):
    // no token in request
case errors.Is(err, authaction.ErrTokenInvalid):
    // bad signature, issuer, or audience
}
```

## License

MIT
