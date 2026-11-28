<script lang="ts">
  import { auth } from '#lib/auth.svelte.ts';

  let userInfo = $state<Record<string, unknown> | null>(null);
  let userInfoError = $state('');
  let loading = $state(false);

  async function loadUserInfo() {
    loading = true;
    userInfoError = '';
    try {
      userInfo = await auth.loadUserInfo();
    } catch (e) {
      userInfoError = e instanceof Error ? e.message : 'Failed to load UserInfo.';
    } finally {
      loading = false;
    }
  }
</script>

<svelte:head><title>Protected — Tapu Direct</title></svelte:head>

<main>
  <h1>Protected page</h1>

  {#if auth.loading}
    <p>Loading…</p>
  {:else if !auth.authenticated}
    <p>You must sign in to view this page.</p>
    <button onclick={() => auth.login('/protected')}>Sign in</button>
  {:else}
    <p>Welcome, <strong>{auth.username}</strong>.</p>
    <button disabled={loading} onclick={loadUserInfo}>
      {loading ? 'Loading…' : 'Call /oauth/userinfo'}
    </button>
    {#if userInfoError}<p class="error">{userInfoError}</p>{/if}
    {#if userInfo}<pre>{JSON.stringify(userInfo, null, 2)}</pre>{/if}
    <p><a href="/">Home</a></p>
  {/if}
</main>

<style>
  main { max-width: 32rem; margin: 2rem auto; font-family: system-ui, sans-serif; }
  .error { color: #c00; }
  pre { background: #f4f4f4; padding: 1rem; overflow: auto; }
</style>
