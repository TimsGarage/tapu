<script lang="ts">
  import { onMount } from 'svelte';
  import { goto } from '$app/navigation';
  import { auth } from '#lib/auth.svelte.ts';

  let error = $state('');

  onMount(async () => {
    try {
      const returnTo = await auth.completeLogin();
      await goto(returnTo, { replaceState: true });
    } catch (e) {
      error = e instanceof Error ? e.message : 'Authentication failed.';
    }
  });
</script>

<svelte:head><title>Signing in…</title></svelte:head>

<main>
  <h1>Completing sign-in</h1>
  {#if error}
    <p class="error" role="alert">{error}</p>
    <p><a href="/">Return home</a></p>
  {:else}
    <p>Please wait…</p>
  {/if}
</main>

<style>
  main { max-width: 32rem; margin: 2rem auto; font-family: system-ui, sans-serif; }
  .error { color: #c00; }
</style>
