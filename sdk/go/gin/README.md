# tapu-gin (`sdk/go/gin`)

Gin middleware for verifying [Tapu](https://github.com/timsgarage/tapu) access tokens in any Go/Gin backend.

The actual token verification lives in the framework-free module
[`sdk/go/jose`](../jose) (`github.com/timsgarage/tapu/sdk/go/tapujwt`) — use that
directly for non-gin backends. This package wraps it with gin middleware.

## Install

```bash
go get github.com/timsgarage/tapu/sdk/go/gin
```

Go modules resolve via git tags — release with
`git tag sdk-go-gin-v0.1.0 && git push origin sdk-go-gin-v0.1.0`.

## Quick start

```go
package main

import (
	"log"

	"github.com/gin-gonic/gin"
	tapugin "github.com/timsgarage/tapu/sdk/go/gin"
)

func main() {
	mw, err := tapugin.NewMiddleware(tapugin.Config{
		IssuerURL: "https://auth.example.com", // your Tapu server
		Audience:  "my-api",                     // your service audience in Tapu
	})
	if err != nil {
		log.Fatal(err)
	}

	r := gin.Default()

	// Protect all routes under /api
	api := r.Group("/api")
	api.Use(mw.AuthRequired())
	{
		api.GET("/me", func(c *gin.Context) {
			subject, _ := tapugin.SubjectFromContext(c)
			username, _ := tapugin.UsernameFromContext(c)
			c.JSON(200, gin.H{
				"subject":  subject,
				"username": username,
			})
		})

		// Require a specific scope
		api.POST("/admin-action",
			mw.RequireScope("admin"),
			func(c *gin.Context) {
				c.JSON(200, gin.H{"ok": true})
			},
		)
	}

	// Public route with optional auth
	r.GET("/public", mw.AuthOptional(), func(c *gin.Context) {
		claims, authenticated := tapugin.ClaimsFromContext(c)
		c.JSON(200, gin.H{
			"authenticated": authenticated,
			"subject":       claims.Subject, // empty if not authenticated
		})
	})

	r.Run(":3000")
}
```

## How it works

1. Fetches Tapu's Ed25519 public keys from `{IssuerURL}/.well-known/jwks.json` (cached, auto-refreshed every 5 min)
2. On each request, extracts the `Bearer` token from the `Authorization` header
3. Verifies the JWT signature (EdDSA), issuer, expiration, and `token_type=access_token`
4. Optionally validates the `aud` claim against your configured `Audience`
5. Stores the claims in the Gin context for your handlers

## API

| Function | Description |
|----------|-------------|
| `NewMiddleware(Config)` | Create the middleware. Fetches JWKS lazily on first request. |
| `mw.AuthRequired()` | Gin middleware — rejects requests without a valid token (401) |
| `mw.AuthOptional()` | Gin middleware — verifies token if present, never rejects |
| `mw.RequireScope(scope)` | Gin middleware — requires a scope in the token (403) |
| `ClaimsFromContext(c)` | Get full claims from Gin context |
| `SubjectFromContext(c)` | Get the Tapu user UUID (`sub` claim) |
| `UsernameFromContext(c)` | Get the username (requires `profile` scope) |

## Config

| Field | Required | Description |
|-------|----------|-------------|
| `IssuerURL` | yes | Base URL of your Tapu server |
| `Audience` | no | Expected `aud` claim. Skip to accept any audience |
| `HTTPClient` | no | Custom HTTP client for JWKS fetching |
| `JWKSRefreshTTL` | no | How often to re-fetch keys (default 5 min) |
