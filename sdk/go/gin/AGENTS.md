# tapu-gin — LLM Cheat Sheet

Gin middleware that verifies Tapu EdDSA JWT access tokens via JWKS.
Module: `github.com/timsgarage/tapu/sdk/go/gin` (this folder: `sdk/go/gin/`)

## Setup

```go
import tapugin "github.com/timsgarage/tapu/sdk/go/gin"

mw, err := tapugin.NewMiddleware(tapugin.Config{
    IssuerURL: "https://auth.example.com", // Tapu server base URL
    Audience:  "my-api",                     // your service audience in Tapu (optional)
})
```

## Middleware

```go
api := r.Group("/api")
api.Use(mw.AuthRequired())              // 401 without valid Bearer token
api.Use(mw.AuthOptional())              // verify if present, never reject
api.Use(mw.RequireScope("admin"))       // 403 without scope (chain after AuthRequired)
```

## In handlers

```go
claims, ok := tapugin.ClaimsFromContext(c)   // full claims
sub, _   := tapugin.SubjectFromContext(c)    // user UUID ("sub")
user, _  := tapugin.UsernameFromContext(c)   // username (needs "profile" scope)
claims.HasScope("profile")                   // check scope
```

## One-off verification (e.g. login exchange)

```go
claims, err := mw.VerifyToken(ctx, rawTokenString)
```

## Dev mode (no Tapu instance needed)

```go
mw, _ := tapugin.NewMiddleware(tapugin.Config{DevMode: true, Audience: "my-api"})
// Any Bearer token accepted, returns DefaultDevClaims() (iss="tapu-dev.local").
// Blocked if APP_ENV=production. NEVER use in production.
```

## Token claims shape

`sub`, `aud` (service audience), `iss`, `exp`, `client_id`, `scope`, `token_type="access_token"`, `username` (if profile scope), `kid` header.

## Rules

- JWKS fetched lazily on first request, cached, auto-refreshed (default 5 min).
- Only EdDSA accepted. Issuer and expiry always validated.
- Audience validated when `Config.Audience` is set.
- Working example: `../../../examples/gin-backend/main.go`
