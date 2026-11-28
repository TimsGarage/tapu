# @timsgarage/svelte-auth — LLM Cheat Sheet

Svelte 5 authentication library for Tapu. Two modes:

| Import | Mode | Tokens |
|--------|------|--------|
| `@timsgarage/svelte-auth/direct` | Browser → Tapu PKCE | sessionStorage (XSS risk, needs CSP) |
| `@timsgarage/svelte-auth/backend` | Browser → your backend → Tapu | HttpOnly cookie (safe) — recommended |

Package lives at `sdk/svelte/` in the tapu repo.

## Direct mode

```ts
import { createDirectAuth } from '@timsgarage/svelte-auth/direct';
const auth = createDirectAuth({
  issuerUrl: 'https://auth.example.com',
  clientId: 'my-spa-client',
  audience: 'my-spa-api',
  redirectUri: `${location.origin}/auth/callback`
});
// auth.login(returnTo?) · on /auth/callback: await auth.completeLogin() then goto(returnTo)
// auth.logout() · auth.loadUserInfo() · auth.getAccessToken()
// reactive: auth.authenticated · auth.user · auth.username · auth.subject · auth.loading · auth.error
```

## Backend mode

```ts
import { createBackendAuth } from '@timsgarage/svelte-auth/backend';
const auth = createBackendAuth({ apiBaseUrl: 'http://localhost:3000', authPrefix: '/auth', apiPrefix: '/api' });
// onMount: await auth.init()
// auth.login(returnTo?) · auth.logout() · auth.api<T>('/todos', {method:'POST', body})
// reactive: auth.authenticated · auth.username · auth.subject · auth.loading
```

## Dev mode (no Tapu instance needed)

```ts
// Direct: devMode: true → login() creates fake session instantly (dev-user)
const auth = createDirectAuth({ ..., devMode: true });
// Backend: nothing on frontend — set DEV_MODE=true in the Gin backend env
// (sdk/go/gin blocks it if APP_ENV=production)
// NEVER enable in production.
```

## SvelteKit v3 rules

- Config in `sveltekit()` plugin in `vite.config.ts` — NOT `svelte.config.js`
- `#lib` not `$lib` (`"imports": {"#lib/*": "./src/lib/*"}` in package.json)
- `app.html`: `%sveltekit.head%` + `%sveltekit.body%`
- Deps: `svelte ^5.57.1`, `@sveltejs/kit ^3.0.0`, `vite ^8.3.0`, `typescript ^6.0.3`
- SPA: `adapter-static` with `fallback: 'index.html'`, CSP `mode: 'hash'`
- Link in examples: `"@timsgarage/svelte-auth": "file:../../sdk/svelte"` (from `examples/<name>/`), `"file:../../../sdk/svelte"` (from `examples/gin-backend/frontend/`)

## Working examples

- `../../examples/svelte-direct-spa/` — SvelteKit SPA, PKCE against Tapu
- `../../examples/gin-backend/frontend/` — SvelteKit + Gin backend using `sdk/go/gin`

## Rules

- Backend mode preferred. Direct mode: never localStorage, always strict CSP.
- Register service audience + OAuth client in Tapu `/admin` first.
- Use `sub` as the user ID in your app.
