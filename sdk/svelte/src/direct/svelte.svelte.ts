import { TapuDirectAuth, type DirectAuthConfig } from './auth.ts';
import type { AuthResult, TapuUser } from '../types.ts';

/**
 * Svelte 5 reactive wrapper around TapuDirectAuth.
 * Uses $state for reactive auth state that components can bind to.
 *
 * Usage in a Svelte component:
 *
 * ```svelte
 * <script>
 *   import { createDirectAuth } from 'tapu-svelte-auth/direct';
 *   const auth = createDirectAuth({ issuerUrl, clientId, audience });
 * </script>
 *
 * {#if auth.loading}
 *   <p>Loading…</p>
 * {:else if auth.authenticated}
 *   <p>Welcome, {auth.username}</p>
 * {:else}
 *   <button onclick={() => auth.login()}>Sign in</button>
 * {/if}
 * ```
 */
export class DirectAuthState {
  private readonly client: TapuDirectAuth;

  user = $state<TapuUser | null>(null);
  expiresAt = $state<Date | null>(null);
  scope = $state('');
  loading = $state(true);
  error = $state('');
  /** True when running in dev mode (no real Tapu instance needed). */
  devMode = $state(false);

  constructor(config: DirectAuthConfig) {
    this.client = new TapuDirectAuth(config);
    this.devMode = config.devMode ?? false;
    this.restore();
  }

  /** True when a valid (unexpired) session exists. */
  get authenticated(): boolean {
    return this.user !== null;
  }

  /** Username from the profile scope, or the subject as fallback. */
  get username(): string {
    return this.user?.preferred_username || this.user?.sub || '';
  }

  get subject(): string {
    return this.user?.sub || '';
  }

  /** Restore session from sessionStorage on init. */
  private restore(): void {
    const stored = this.client.getAuth();
    if (stored) {
      this.user = stored.user;
      this.expiresAt = new Date(stored.expiresAt);
      this.scope = stored.scope;
    }
    this.loading = false;
  }

  /** Redirect to Tapu to start the login flow (in dev mode: create the fake session). */
  async login(returnTo?: string): Promise<void> {
    this.error = '';
    try {
      await this.client.login(returnTo);
      // In dev mode no redirect happens — refresh reactive state from storage.
      this.restore();
    } catch (e) {
      this.error = e instanceof Error ? e.message : 'Login failed';
    }
  }

  /** Complete the OAuth callback (call on /auth/callback page). Returns the path to navigate to. */
  async completeLogin(): Promise<string> {
    this.loading = true;
    this.error = '';
    try {
      const { result, returnTo } = await this.client.completeLogin();
      this.applyResult(result);
      return returnTo;
    } catch (e) {
      this.error = e instanceof Error ? e.message : 'Authentication failed';
      throw e;
    } finally {
      this.loading = false;
    }
  }

  /** Call Tapu's /oauth/userinfo. */
  async loadUserInfo(): Promise<Record<string, unknown>> {
    return this.client.loadUserInfo();
  }

  /** Get the raw access token for API calls. */
  getAccessToken(): string | null {
    return this.client.getAccessToken();
  }

  /** Local logout — clears sessionStorage. */
  logout(): void {
    this.client.logout();
    this.user = null;
    this.expiresAt = null;
    this.scope = '';
  }

  private applyResult(result: AuthResult): void {
    this.user = result.user;
    this.expiresAt = new Date(result.expiresAt);
    this.scope = result.scope;
  }
}

/** Factory function for creating a reactive direct-auth state. */
export function createDirectAuth(config: DirectAuthConfig): DirectAuthState {
  return new DirectAuthState(config);
}
