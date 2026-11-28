import type { TapuUser, AuthResult } from '../types.ts';
import { TapuAuthError } from '../types.ts';
import { isValidReturnPath } from '../utils.ts';

/**
 * Backend (opaque session) authentication for Tapu.
 *
 * In this mode, the browser never sees OAuth tokens. Instead:
 * 1. The frontend redirects to the backend's `/auth/login` endpoint
 * 2. The backend (e.g. Gin + tapu-gin-auth) handles the OAuth flow with Tapu
 * 3. The backend sets an opaque, HttpOnly session cookie
 * 4. The frontend calls backend API endpoints with `credentials: 'include'`
 *
 * This is the recommended mode when you have a backend, because it
 * keeps tokens away from the browser entirely (XSS-safe).
 */

export interface BackendAuthConfig {
  /**
   * Base URL of your backend API (not Tapu).
   * All auth endpoints are relative to this.
   * E.g. "http://localhost:3000" or "" for same-origin.
   */
  apiBaseUrl?: string;

  /** Path prefix for auth endpoints on the backend. Defaults to "/auth". */
  authPrefix?: string;

  /** Path prefix for API endpoints the backend protects. Defaults to "/api". */
  apiPrefix?: string;

  /** Where to redirect after login. Defaults to "/". */
  afterLoginPath?: string;
}

interface SessionResponse {
  authenticated: boolean;
  user?: TapuUser & {
    clientId?: string;
    audience?: string;
    scope?: string;
    sessionExpiresAt?: string;
  };
  csrfToken?: string;
}

export class TapuBackendAuth {
  private readonly apiBase: string;
  private readonly authPrefix: string;
  private readonly apiPrefix: string;
  private readonly afterLoginPath: string;
  private csrfToken = '';

  constructor(config: BackendAuthConfig = {}) {
    this.apiBase = (config.apiBaseUrl ?? '').replace(/\/+$/, '');
    this.authPrefix = config.authPrefix ?? '/auth';
    this.apiPrefix = config.apiPrefix ?? '/api';
    this.afterLoginPath = config.afterLoginPath ?? '/';
  }

  /**
   * Check the current session by calling the backend's "me" endpoint.
   * Returns the user if authenticated, null otherwise.
   */
  async getSession(): Promise<(TapuUser & Record<string, unknown>) | null> {
    const resp = await fetch(`${this.apiBase}${this.authPrefix}/me`, {
      credentials: 'include',
      headers: { Accept: 'application/json' }
    });

    if (resp.status === 401) return null;
    if (!resp.ok) {
      throw new TapuAuthError('session_failed', `Session check returned HTTP ${resp.status}`);
    }

    const body = (await resp.json()) as SessionResponse;
    if (body.csrfToken) this.csrfToken = body.csrfToken;
    if (!body.authenticated || !body.user) return null;
    // Spread into a Record-compatible shape
    return { ...body.user } as TapuUser & Record<string, unknown>;
  }

  /**
   * Redirect the browser to the backend's login endpoint.
   * The backend will in turn redirect to Tapu's /oauth/authorize.
   */
  login(returnTo?: string): void {
    if (typeof window === 'undefined') return;
    const safe = isValidReturnPath(returnTo) ? returnTo : this.afterLoginPath;
    window.location.assign(
      `${this.apiBase}${this.authPrefix}/login?return_to=${encodeURIComponent(safe)}`
    );
  }

  /**
   * Log out via the backend. Requires CSRF token from a prior getSession() call.
   */
  async logout(): Promise<void> {
    const resp = await fetch(`${this.apiBase}${this.authPrefix}/logout`, {
      method: 'POST',
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': this.csrfToken
      },
      body: '{}'
    });

    if (!resp.ok && resp.status !== 204) {
      throw new TapuAuthError('logout_failed', `Logout returned HTTP ${resp.status}`);
    }

    this.csrfToken = '';
  }

  /**
   * Make an authenticated API call to the backend.
   * Automatically includes credentials and CSRF token for mutations.
   *
   * @param path - Path relative to apiPrefix, e.g. "/todos"
   * @param options - Fetch options (method, body, etc.)
   */
  async api<T = unknown>(
    path: string,
    options: {
      method?: string;
      body?: unknown;
      headers?: Record<string, string>;
    } = {}
  ): Promise<T> {
    const method = options.method ?? 'GET';
    const headers: Record<string, string> = {
      Accept: 'application/json',
      ...options.headers
    };

    if (options.body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }

    if (!['GET', 'HEAD', 'OPTIONS'].includes(method.toUpperCase())) {
      headers['X-CSRF-Token'] = this.csrfToken;
    }

    const resp = await fetch(`${this.apiBase}${this.apiPrefix}${path}`, {
      method,
      credentials: 'include',
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined
    });

    if (resp.status === 204) return null as T;

    const data = await resp.json().catch(() => ({}));

    if (!resp.ok) {
      const err = data as Record<string, string>;
      throw new TapuAuthError(err.error ?? 'request_failed', err.message ?? `HTTP ${resp.status}`);
    }

    return data as T;
  }

  /** Get the CSRF token (needed for manual fetch calls). */
  getCsrfToken(): string {
    return this.csrfToken;
  }

  /** Convert an AuthResult-like session into the shared AuthResult shape. */
  toAuthResult(user: TapuUser & Record<string, unknown>): AuthResult {
    return {
      user: { sub: user.sub, preferred_username: user.preferred_username },
      expiresAt: (user.sessionExpiresAt as string) ?? new Date().toISOString(),
      scope: (user.scope as string) ?? ''
    };
  }
}
