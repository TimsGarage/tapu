<script lang="ts">
  import { auth } from '#lib/auth.svelte.ts';
</script>

<svelte:head><title>Tapu Direct — Home</title></svelte:head>

<main>
  <h1>Tapu Direct SPA</h1>
  <p>This app authenticates directly against Tapu using OAuth 2.0 + PKCE. Tokens stay in the browser (sessionStorage).</p>

  {#if auth.loading}
    <p>Loading…</p>
  {:else if auth.authenticated}
    <p>Welcome, <strong>{auth.username}</strong>!</p>
    <dl>
      <dt>Subject</dt><dd>{auth.subject}</dd>
      <dt>Scope</dt><dd>{auth.scope}</dd>
      <dt>Expires</dt><dd>{auth.expiresAt?.toLocaleString()}</dd>
    </dl>
    <p><a href="/protected">Go to protected page</a></p>
    <button onclick={() => auth.logout()}>Sign out</button>
  {:else}
    <p>You are not signed in.</p>
    <button onclick={() => auth.login('/')}>Sign in with Tapu</button>
  {/if}

  {#if auth.error}
    <p class="error" role="alert">{auth.error}</p>
  {/if}
</main>

<style>
  main { max-width: 32rem; margin: 2rem auto; font-family: system-ui, sans-serif; }
  .error { color: #c00; }
  button { padding: 0.5rem 1rem; cursor: pointer; }
  dl { display: grid; grid-template-columns: auto 1fr; gap: 0.25rem 1rem; }
  dt { font-weight: bold; }
</style>
