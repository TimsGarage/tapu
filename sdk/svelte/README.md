# @tapu/svelte-auth

Svelte authentication library for [Tapu IAM](https://github.com/timsgarage/tapu). Supports two integration patterns:

| Mode | Import | When to use |
|------|--------|-------------|
| **Direct** (PKCE) | `@tapu/svelte-auth/direct` | SPA with no backend. Browser talks to Tapu directly. Tokens in `sessionStorage`. |
| **Backend** (opaque session) | `@tapu/svelte-auth/backend` | You have a backend (e.g. Gin + [`sdk/go/gin`](../go/gin)). Tokens never reach the browser. |

## Install

```bash
npm install @tapu/svelte-auth
```

Requires Svelte 5+.

---

## Mode 1: Direct (browser → Tapu)

```svelte
<script lang="ts">
  import { createDirectAuth } from '@tapu/svelte-auth/direct';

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
  import { createBackendAuth } from '@tapu/svelte-auth/backend';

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
| Backend + Gin | `../../examples/gin-backend/` | SvelteKit frontend + Gin backend with tapu-gin-auth |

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
# Terminal 1 — Gin backend (uses tapu-gin-auth)
cd ../../examples/gin-backend
go run .             # starts on :3000, defaults: TAPU_ISSUER_URL=http://127.0.0.1:8080

# Terminal 2 — SvelteKit frontend
cd ../../examples/gin-backend/frontend
npm install
npm run dev          # starts on http://127.0.0.1:5173, proxies /api and /auth to :3000
```

---

## API reference

### `@tapu/svelte-auth/direct`

| Export | Description |
|--------|-------------|
| `createDirectAuth(config)` | Create reactive Svelte auth state |
| `TapuDirectAuth` | Non-reactive class (vanilla JS) |
| `DirectAuthConfig` | `{ issuerUrl, clientId, audience, scope?, redirectUri?, afterLoginPath? }` |

**State properties:** `authenticated`, `user`, `username`, `subject`, `scope`, `expiresAt`, `loading`, `error`

**Methods:** `login(returnTo?)`, `completeLogin()`, `loadUserInfo()`, `getAccessToken()`, `logout()`

### `@tapu/svelte-auth/backend`

| Export | Description |
|--------|-------------|
| `createBackendAuth(config?)` | Create reactive Svelte auth state |
| `TapuBackendAuth` | Non-reactive class |
| `BackendAuthConfig` | `{ apiBaseUrl?, authPrefix?, apiPrefix?, afterLoginPath? }` |

**State properties:** `authenticated`, `user`, `username`, `subject`, `loading`, `error`

**Methods:** `init()`, `login(returnTo?)`, `logout()`, `api(path, options)`
