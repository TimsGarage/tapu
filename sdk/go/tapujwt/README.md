# @tapu/go-tapujwt — framework-free Tapu token verification

Go module: `github.com/timsgarage/tapu/sdk/go/tapujwt`

Verifies Tapu-issued EdDSA (Ed25519) access tokens against the issuer's JWKS.
No web framework required — works with stdlib `net/http`, gin, or anything
else. The gin middleware (`sdk/go/gin`) is a thin wrapper around this module.

## Usage

```go
verifier, err := tapujwt.NewVerifier(tapujwt.Config{
    IssuerURL: "https://auth.example.com", // Tapu server
    Audience:  "my-api",                    // expected service audience
})
if err != nil { log.Fatal(err) }

claims, err := verifier.Verify(ctx, rawBearerToken)
if err != nil { /* 401 */ }
// claims.Subject, claims.Username, claims.HasScope("profile"), ...
```

`Verify` enforces: EdDSA signing method, `kid` present, issuer match,
required expiry, `token_type == "access_token"`, and audience (if set).
The JWKS is cached (default 5 min TTL) and refreshed on unknown `kid`.

## Releases

Tagged as `sdk-go-tapujwt-v*` (see `publish-jose.yml`); consumers run
`go get github.com/timsgarage/tapu/sdk/go/tapujwt@vX.Y.Z`.

Dev-mode bypass is intentionally NOT part of this module — each consumer
implements its own (see `sdk/go/gin` for an example guarded by
`APP_ENV=production`).
