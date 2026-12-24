# Tapu — LLM Integration Cheat Sheet

Tapu is a self-hosted OAuth 2.0/OIDC IAM. EdDSA JWTs, Auth Code + PKCE S256 only.
JWKS: `{issuer}/.well-known/jwks.json`. Scopes: `openid profile`. Refresh tokens: confidential clients only, rotated on use, reuse revokes the family.

## Libraries (all inside this repo)

| Library | Path | Import | Use |
|---------|------|--------|-----|
| Go token verifier (framework-free) | `sdk/go/tapujwt/` | `github.com/timsgarage/tapu/sdk/go/tapujwt` | JWKS + EdDSA verification of Tapu JWTs, no gin |
| Go OIDC client (framework-free) | `sdk/go/oidc/` | `github.com/timsgarage/tapu/sdk/go/oidc` | Auth-code+PKCE login handlers + cookie session for stdlib backends (wraps tapujwt) |
| Go/Gin middleware | `sdk/go/gin/` | `github.com/timsgarage/tapu/sdk/go/gin` | Gin wrapper around `sdk/go/tapujwt` |
| Svelte/npm auth | `sdk/svelte/` | `@timsgarage/svelte-auth/direct` · `@timsgarage/svelte-auth/backend` | Svelte 5 auth (PKCE or backend) |

For non-gin Go backends (stdlib `net/http` etc.):
- API-only (SPA does the login): verify Bearer tokens with `sdk/go/tapujwt` —
  `tapujwt.NewVerifier(tapujwt.Config{IssuerURL, Audience})` → `verifier.Verify(ctx, token)`
- Cookie-session backend: mount `sdk/go/oidc` handlers (`LoginHandler`,
  `CallbackHandler`, `LogoutHandler`) and verify via `client.Verify(ctx, oidc.TokenFromRequest(r, client.CookieName()))`

## Pick a pattern

- **Has a backend?** → backend mode (opaque HttpOnly cookie, XSS-safe). Recommended.
- **Pure SPA, no backend?** → direct PKCE mode (tokens in sessionStorage, needs strict CSP).

## Go/Gin backend (`sdk/go/gin`)

```go
import tapugin "github.com/timsgarage/tapu/sdk/go/gin"

mw, _ := tapugin.NewMiddleware(tapugin.Config{IssuerURL: "https://auth.example.com", Audience: "my-api"})
api := r.Group("/api"); api.Use(mw.AuthRequired())
// handlers: tapugin.SubjectFromContext(c), tapugin.ClaimsFromContext(c)
// scopes: mw.RequireScope("admin")  // one-off: mw.VerifyToken(ctx, token)
```

## Svelte frontend (`sdk/svelte`)

```ts
// Direct:
import { createDirectAuth } from '@timsgarage/svelte-auth/direct';
const auth = createDirectAuth({ issuerUrl, clientId, audience, redirectUri });
// auth.login(returnTo?) · auth.completeLogin() on /auth/callback · auth.logout() · auth.loadUserInfo()

// Backend:
import { createBackendAuth } from '@timsgarage/svelte-auth/backend';
const auth = createBackendAuth({ apiBaseUrl, authPrefix: '/auth', apiPrefix: '/api' });
// auth.init() on mount · auth.login() · auth.logout() · auth.api('/todos', {method:'POST', body})
```

## SvelteKit v3 rules

- Config in `sveltekit()` plugin inside `vite.config.ts` — NOT `svelte.config.js`
- `#lib` not `$lib` (add `"imports": {"#lib/*": "./src/lib/*"}` to package.json)
- `app.html` needs `%sveltekit.head%` + `%sveltekit.body%`
- Deps: `svelte ^5.57.1`, `@sveltejs/kit ^3.0.0`, `vite ^8.3.0`, `typescript ^6.0.3`
- SPA: `adapter-static` with `fallback: 'index.html'`, CSP `mode: 'hash'`
- Examples use the published package `"@timsgarage/svelte-auth": "^0.1.0"` from GitHub Packages (`.npmrc`: `@timsgarage:registry=https://npm.pkg.github.com` + PAT with read:packages in `~/.npmrc`)

## Working examples (all in `examples/`)

- `examples/sveltekit-spa/` — direct PKCE (oidc-client-ts)
- `examples/svelte-direct-spa/` — direct PKCE with `@timsgarage/svelte-auth`
- `examples/gin-backend/` — Gin backend (`sdk/go/gin`) + SvelteKit frontend

## Dev mode (skip local Tapu for development)

- Gin: `Config{DevMode: true}` — any Bearer token accepted, returns
  `DefaultDevClaims()` (iss=`tapu-dev.local`). Blocked if `APP_ENV=production`.
  Example: `DEV_MODE=true` in `examples/gin-backend/.env`.
- Svelte direct: `devMode: true` in config — `login()` creates a fake session
  instantly. Example: `PUBLIC_DEV_MODE=true` in `examples/svelte-direct-spa/.env`.
- Never enable dev mode in production.

## Security rules

- Never localStorage. sessionStorage only in direct mode.
- Backend mode: HttpOnly + SameSite=Lax cookies, CSRF on all mutations.
- Use `sub` claim as the user ID in your app's database.
- Register services + OAuth clients in Tapu admin UI (`/admin`) first.
