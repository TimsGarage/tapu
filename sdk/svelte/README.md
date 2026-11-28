# @timsgarage/svelte-auth

Svelte authentication library for [Tapu IAM](https://github.com/timsgarage/tapu). Supports two integration patterns:

| Mode | Import | When to use |
|------|--------|-------------|
| **Direct** (PKCE) | `@timsgarage/svelte-auth/direct` | SPA with no backend. Browser talks to Tapu directly. Tokens in `sessionStorage`. |
| **Backend** (opaque session) | `@timsgarage/svelte-auth/backend` | You have a backend (e.g. Gin + [`sdk/go/gin`](../go/gin)). Tokens never reach the browser. |

## Install

Published to **GitHub Packages** (not the public npm registry). See
[Consuming from GitHub Packages](#consuming-from-github-packages) below
for `.npmrc` setup.

```bash
npm install @timsgarage/svelte-auth
```

Released via `git tag sdk-svelte-v*` which triggers the publish workflow.

Requires Svelte 5+.

---

## Mode 1: Direct (browser → Tapu)

```svelte
<script lang="ts">
  import { createDirectAuth } from '@timsgarage/svelte-auth/direct';

  const auth = createDirectAuth({
    issuerUrl: 'https://auth.example.com',
    clientId: 'my-spa-client',
    audience: 'my-spa-api',
    redirectUri: `${window.location.origin}/auth/callback`
  });
</script>

{#if auth.loading}
  <p>Loading…</p>
{:else if auth.authenticated}
  <p>Welcome, {auth.username}!</p>
  <button onclick={() => auth.logout()}>Sign out</button>
{:else}
  <button onclick={() => auth.login('/')}>Sign in</button>
{/if}
```

### Callback page (`/auth/callback`)

```svelte
<script lang="ts">
  import { onMount } from 'svelte';
  import { goto } from '$app/navigation';
  import { auth } from '$lib/auth.svelte.ts';

  onMount(async () => {
    const returnTo = await auth.completeLogin();
    await goto(returnTo, { replaceState: true });
  });
</script>
```

### Using the access token

```ts
const token = auth.getAccessToken();
const userInfo = await auth.loadUserInfo(); // calls Tapu /oauth/userinfo
```

> ⚠️ Direct mode stores tokens in `sessionStorage` — vulnerable to XSS. Use a strict CSP. Prefer backend mode when possible.

---

## Mode 2: Backend (browser → your backend → Tapu)

```svelte
<script lang="ts">
  import { onMount } from 'svelte';
  import { createBackendAuth } from '@timsgarage/svelte-auth/backend';

  const auth = createBackendAuth({
    apiBaseUrl: 'http://localhost:3000', // your Gin/other backend
    authPrefix: '/auth',
    apiPrefix: '/api'
  });

  onMount(() => void auth.init());
</script>

{#if auth.loading}
  <p>Loading…</p>
{:else if auth.authenticated}
  <p>Welcome, {auth.username}!</p>
  <button onclick={() => void auth.logout()}>Sign out</button>
{:else}
  <button onclick={() => auth.login('/')}>Sign in</button>
{/if}
```

### Authenticated API calls

```ts
// GET /api/todos
const todos = await auth.api('/todos');

// POST /api/todos (CSRF token sent automatically)
await auth.api('/todos', { method: 'POST', body: { title: 'Buy milk' } });
```

The backend verifies Tapu tokens using [`sdk/go/gin`](../go/gin) and issues an opaque HttpOnly cookie. The browser never sees OAuth tokens.

---

## Examples

| Example | Path | Description |
|---------|------|-------------|
| Direct SPA | `../../examples/svelte-direct-spa/` | SvelteKit SPA, PKCE against Tapu |
| Backend + Gin | `../../examples/gin-backend/` | SvelteKit frontend + Gin backend with `sdk/go/gin` |

### Run the direct example

```bash
cd ../../examples/svelte-direct-spa
npm install
npm run dev          # starts on http://127.0.0.1:5173
# Edit .env (or .env.example) to point at your Tapu server, client ID, and audience.
# Dev defaults are baked in so it starts without configuration.
```

### Run the backend example

```bash
# Terminal 1 — Gin backend (uses sdk/go/gin)
cd ../../examples/gin-backend
go run .             # starts on :3000, defaults: TAPU_ISSUER_URL=http://127.0.0.1:8080

# Terminal 2 — SvelteKit frontend
cd ../../examples/gin-backend/frontend
npm install
npm run dev          # starts on http://127.0.0.1:5173, proxies /api and /auth to :3000
```

---

## API reference

### `@timsgarage/svelte-auth/direct`

| Export | Description |
|--------|-------------|
| `createDirectAuth(config)` | Create reactive Svelte auth state |
| `TapuDirectAuth` | Non-reactive class (vanilla JS) |
| `DirectAuthConfig` | `{ issuerUrl, clientId, audience, scope?, redirectUri?, afterLoginPath?, devMode?, devUser? }` |

**State properties:** `authenticated`, `user`, `username`, `subject`, `scope`, `expiresAt`, `loading`, `error`, `devMode`

**Methods:** `login(returnTo?)`, `completeLogin()`, `loadUserInfo()`, `getAccessToken()`, `logout()`

### `@timsgarage/svelte-auth/backend`

| Export | Description |
|--------|-------------|
| `createBackendAuth(config?)` | Create reactive Svelte auth state |
| `TapuBackendAuth` | Non-reactive class |
| `BackendAuthConfig` | `{ apiBaseUrl?, authPrefix?, apiPrefix?, afterLoginPath? }` |

**State properties:** `authenticated`, `user`, `username`, `subject`, `loading`, `error`

**Methods:** `init()`, `login(returnTo?)`, `logout()`, `api(path, options)`

---

## Dev mode (no Tapu instance needed)

```ts
// Direct mode: devMode skips the OAuth redirect entirely
const auth = createDirectAuth({ ..., devMode: true });
// login() instantly creates a fake session (dev-user / UUID ...0001)
```

In examples, toggle via env: `PUBLIC_DEV_MODE=true` (direct-spa) or `DEV_MODE=true` (gin-backend). Never enable in production.

---

## Publishing

```bash
git tag sdk-svelte-v0.1.0 && git push origin sdk-svelte-v0.1.0
```

Triggers `.github/workflows/publish-svelte.yml`: tests → typecheck →
`npm publish` to **GitHub Packages** (`https://npm.pkg.github.com`).
Requires the `NPM_TOKEN` secret (a GitHub PAT with `read:packages` /
`write:packages`) in the repo settings.

---

## Consuming from GitHub Packages

GitHub Packages requires authentication even for public packages. Configure
npm to use the GitHub registry for the `@timsgarage` scope.

### 1. Create a GitHub Personal Access Token

Go to **github.com → Settings → Developer settings → Personal access tokens →
Fine-grained tokens → Generate new token** with:

| Setting | Value |
|---------|-------|
| Token name | `tapu-packages-read` |
| Expiration | your choice |
| Repository access | the `tapu` repo (or all repos) |
| Permissions → Packages | **Read** (Read and write if you also publish) |

Copy the token (`ghp_…`).

### 2. Configure `.npmrc`

In your consuming project, create or edit `.npmrc`:

```ini
//npm.pkg.github.com/:_authToken=ghp_YOUR_TOKEN_HERE
@timsgarage:registry=https://npm.pkg.github.com
```

Or via environment variable (CI-friendly):

```bash
export NODE_AUTH_TOKEN=ghp_YOUR_TOKEN_HERE
```

with `.npmrc` containing only:

```ini
@timsgarage:registry=https://npm.pkg.github.com
```

Then:

```bash
npm install @timsgarage/svelte-auth
```

### 3. CI (GitHub Actions)

```yaml
- uses: actions/setup-node@v4
  with:
      registry-url: https://npm.pkg.github.com
- run: npm ci
  env:
      NODE_AUTH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```

The built-in `GITHUB_TOKEN` works for reading packages from the same repo.
