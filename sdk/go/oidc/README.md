# @tapu/go-oidc — Tapu OIDC client for stdlib Go backends

Go module: `github.com/timsgarage/tapu/sdk/go/oidc`

Implements the OAuth 2.0 Authorization Code + PKCE (S256) login flow against
a Tapu IAM server for any `net/http` backend (no gin required), and verifies
the resulting access tokens via [`sdk/go/tapujwt`](../tapujwt).

## Usage

```go
client, err := oidc.NewClient(oidc.Config{
    IssuerURL:   "https://auth.example.com",
    ClientID:    "my-backend",
    Audience:    "my-backend",                       // service audience in Tapu
    RedirectURI: "https://app.example.com/auth/callback",
    // ClientSecret: "...",                          // confidential client only
    // CookieName:  "tapu_auth",                     // default
})
if err != nil { log.Fatal(err) }

mux.Handle("GET /auth/login", http.HandlerFunc(client.LoginHandler))
mux.Handle("GET /auth/callback", http.HandlerFunc(client.CallbackHandler))
mux.Handle("POST /auth/logout", http.HandlerFunc(client.LogoutHandler))

// protect routes:
claims, err := client.Verify(r.Context(), oidc.TokenFromRequest(r, client.CookieName()))
```

The access token is stored in an HttpOnly, SameSite=Lax cookie. Pure API
backends that don't do browser logins don't need this module at all — just
verify Bearer tokens with `sdk/go/tapujwt`.

## Refreshing sessions

When Tapu issues a refresh token (confidential clients), the callback also
sets a second HttpOnly cookie (`<CookieName>_refresh`). Call
`client.SessionToken(w, r)` per request instead of reading the cookie
yourself: it returns a valid access token, transparently refreshing an
expired one through the refresh cookie and writing the rotated pair back to
`w`. It returns `""` when the session is dead (caller redirects to login).
Concurrent requests carrying the same rotated refresh token converge on a
short-lived in-memory cache, so rotation never breaks in-flight requests.

## Releases

Tagged as `sdk/go/oidc/v*` (see `publish-oidc.yml`); consumers run
`go get github.com/timsgarage/tapu/sdk/go/oidc@vX.Y.Z`.
