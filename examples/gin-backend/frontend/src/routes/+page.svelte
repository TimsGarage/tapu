<script lang="ts">
  import { onMount } from 'svelte';
  import { auth } from '#lib/auth.svelte.ts';

  let todos = $state<Array<{ id: string; title: string; completed: boolean }>>([]);
  let newTitle = $state('');
  let apiError = $state('');

  onMount(() => {
    void auth.init();
  });

  async function loadTodos() {
    try {
      todos = await auth.api('/todos');
    } catch (e) {
      apiError = e instanceof Error ? e.message : 'Failed to load todos';
    }
  }

  async function addTodo() {
    if (!newTitle.trim()) return;
    try {
      await auth.api('/todos', { method: 'POST', body: { title: newTitle.trim() } });
      newTitle = '';
      await loadTodos();
    } catch (e) {
      apiError = e instanceof Error ? e.message : 'Failed to add todo';
    }
  }

  async function toggleTodo(todo: { id: string; title: string; completed: boolean }) {
    try {
      await auth.api(`/todos/${todo.id}`, {
        method: 'PUT',
        body: { title: todo.title, completed: !todo.completed }
      });
      await loadTodos();
    } catch (e) {
      apiError = e instanceof Error ? e.message : 'Failed to update todo';
    }
  }

  // Load todos when authenticated
  $effect(() => {
    if (auth.authenticated) void loadTodos();
  });
</script>

<svelte:head><title>Tapu via Gin Backend</title></svelte:head>

<main>
  <h1>Tapu via Gin Backend</h1>
  <p>The browser only holds an opaque session cookie. OAuth tokens stay in the Go backend (tapu-gin-auth).</p>

  {#if auth.loading}
    <p>Loading…</p>
  {:else if auth.authenticated}
    <p>Welcome, <strong>{auth.username}</strong>!</p>
    <p>Subject: {auth.subject}</p>

    <section>
      <h2>Todos (protected API)</h2>
      <form onsubmit={(e) => { e.preventDefault(); void addTodo(); }}>
        <input bind:value={newTitle} placeholder="New todo…" />
        <button type="submit">Add</button>
      </form>
      {#if apiError}<p class="error">{apiError}</p>{/if}
      <ul>
        {#each todos as todo (todo.id)}
          <li>
            <label>
              <input
                type="checkbox"
                checked={todo.completed}
                onchange={() => void toggleTodo(todo)}
              />
              {todo.title}
            </label>
          </li>
        {/each}
      </ul>
    </section>

    <button onclick={() => void auth.logout()}>Sign out</button>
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
  input { padding: 0.4rem; }
</style>
