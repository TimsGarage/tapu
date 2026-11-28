import { TapuBackendAuth, type BackendAuthConfig } from './auth.ts';
import type { TapuUser } from '../types.ts';

/**
 * Svelte 5 reactive wrapper around TapuBackendAuth.
 *
 * Usage:
 *
 * ```svelte
 * <script>
 *   import { createBackendAuth } from 'tapu-svelte-auth/backend';
 *   const auth = createBackendAuth({ apiBaseUrl: 'http://localhost:3000' });
 *   $effect(() => { auth.init(); });
 * </script>
 *
 * {#if auth.loading}
 *   <p>Loading…</p>
 * {:else if auth.authenticated}
 *   <p>Welcome, {auth.username}</p>
 *   <button onclick={() => auth.logout()}>Sign out</button>
 * {:else}
 *   <button onclick={() => auth.login()}>Sign in</button>
 * {/if}
 * ```
 */
export class BackendAuthState {
  private readonly client: TapuBackendAuth;

  user = $state<(TapuUser & Record<string, unknown>) | null>(null);
  loading = $state(true);
  error = $state('');

  constructor(config: BackendAuthConfig = {}) {
    this.client = new TapuBackendAuth(config);
  }

  get authenticated(): boolean {
    return this.user !== null;
  }

  get username(): string {
    return this.user?.preferred_username || this.user?.sub || '';
  }

  get subject(): string {
    return this.user?.sub || '';
  }

  /** Fetch the current session from the backend. Call on app init. */
  async init(): Promise<void> {
    this.loading = true;
    this.error = '';
    try {
      this.user = await this.client.getSession();
    } catch (e) {
      this.error = e instanceof Error ? e.message : 'Failed to load session';
      this.user = null;
    } finally {
      this.loading = false;
    }
  }

  /** Redirect to the backend login (which redirects to Tapu). */
  login(returnTo?: string): void {
    this.client.login(returnTo);
  }

  /** Log out via the backend. */
  async logout(): Promise<void> {
    this.error = '';
    try {
      await this.client.logout();
      this.user = null;
    } catch (e) {
      this.error = e instanceof Error ? e.message : 'Logout failed';
    }
  }

  /** Authenticated API call through the backend. */
  api<T = unknown>(
    path: string,
    options?: { method?: string; body?: unknown; headers?: Record<string, string> }
  ): Promise<T> {
    return this.client.api<T>(path, options);
  }
}

/** Factory function for creating a reactive backend-auth state. */
export function createBackendAuth(config?: BackendAuthConfig): BackendAuthState {
  return new BackendAuthState(config);
}
