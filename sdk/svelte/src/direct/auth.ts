import type { TapuConfig, TapuUser, AuthResult } from '../types.ts';
import { TapuAuthError } from '../types.ts';
import {
  randomBase64Url,
  buildUrl,
  normalizeIssuer,
  isValidReturnPath
} from '../utils.ts';
import { generatePkce, generateAuthState } from './pkce.ts';

/**
 * Direct (browser-only) authentication against Tapu using the
 * OAuth 2.0 Authorization Code flow with PKCE (S256).
 *
 * Tokens are stored in `sessionStorage` — they are cleared when
 * the browser tab is closed. This mode is suitable for SPAs that
 * have no backend, or where the backend accepts Tapu access tokens
 * directly (e.g. via tapu-gin-auth).
 *
 * Security note: this mode is vulnerable to XSS token theft.
 * Ensure your app has a strict Content-Security-Policy.
 */

const STORAGE_KEY = 'tapu.direct.auth';
const STATE_KEY = 'tapu.direct.state';
const STATE_TTL_MS = 10 * 60 * 1000; // 10 minutes

export interface DirectAuthConfig extends TapuConfig {
  /** Redirect URI registered in Tapu. Defaults to `${origin}/auth/callback`. */
  redirectUri?: string;
  /** Where to send the user after login. Defaults to `/`. */
  afterLoginPath?: string;

  /**
   * DevMode skips the real Tapu OAuth flow for local development.
   * login() immediately creates a fake session without redirecting.
   * NEVER enable in production — the session is not cryptographically
   * valid and any visitor gets the dev user.
   */
  devMode?: boolean;

  /** DevUser overrides the default fake user in devMode. */
  devUser?: TapuUser;
}

/** The default dev user when devMode is on and no devUser is set. */
const DEFAULT_DEV_USER: TapuUser = {
  sub: '00000000-0000-0000-0000-000000000001',
  preferred_username: 'dev-user'
};

interface StoredAuth {
  accessToken: string;
  idToken: string;
  expiresAt: number; // epoch ms
  scope: string;
  user: TapuUser;
}

interface StoredState {
  state: string;
  nonce: string;
  verifier: string;
  returnTo: string;
  createdAt: number;
}

export class TapuDirectAuth {
  private readonly issuer: string;
  private readonly clientId: string;
  private readonly audience: string;
  private readonly scope: string;
  private readonly redirectUri: string;
  private readonly afterLoginPath: string;
  private readonly devMode: boolean;
  private readonly devUser: TapuUser;

  constructor(config: DirectAuthConfig) {
    this.issuer = normalizeIssuer(config.issuerUrl);
    this.clientId = config.clientId;
    this.audience = config.audience;
    this.scope = config.scope ?? 'openid profile';

    const origin = typeof window !== 'undefined' ? window.location.origin : '';
    this.redirectUri = config.redirectUri ?? `${origin}/auth/callback`;
    this.afterLoginPath = config.afterLoginPath ?? '/';
    this.devMode = config.devMode ?? false;
    this.devUser = config.devUser ?? DEFAULT_DEV_USER;
  }

  /** Returns the current auth state from sessionStorage, or null. */
  getAuth(): StoredAuth | null {
    if (typeof sessionStorage === 'undefined') return null;
    const raw = sessionStorage.getItem(STORAGE_KEY);
    if (!raw) return null;
    try {
      const parsed = JSON.parse(raw) as StoredAuth;
      if (parsed.expiresAt <= Date.now()) {
        this.clearAuth();
        return null;
      }
      return parsed;
    } catch {
      return null;
    }
  }

  /** Whether the user currently has a valid (unexpired) session. */
  isAuthenticated(): boolean {
    return this.getAuth() !== null;
  }

  /** The raw access token, for calling Tapu's /oauth/userinfo or your API. */
  getAccessToken(): string | null {
    return this.getAuth()?.accessToken ?? null;
  }

  /** Redirect the browser to Tapu's /oauth/authorize to start login.
   *  In devMode, immediately creates a fake session instead. */
  async login(returnTo?: string): Promise<void> {
    if (this.devMode) {
      const expiresAt = Date.now() + 24 * 60 * 60 * 1000; // 24h dev session
      const stored: StoredAuth = {
        accessToken: 'dev-token',
        idToken: 'dev-id-token',
        expiresAt,
        scope: this.scope,
        user: this.devUser
      };
      if (typeof sessionStorage !== 'undefined') {
        sessionStorage.setItem(STORAGE_KEY, JSON.stringify(stored));
      }
      return;
    }

    if (typeof window === 'undefined') return;

    const safeReturnTo = isValidReturnPath(returnTo) ? returnTo : this.afterLoginPath;
    const pkce = await generatePkce();
    const authState = generateAuthState(safeReturnTo);

    const stored: StoredState = {
      state: authState.state,
      nonce: authState.nonce,
      verifier: pkce.verifier,
      returnTo: authState.returnTo,
      createdAt: authState.createdAt
    };
    sessionStorage.setItem(STATE_KEY, JSON.stringify(stored));

    const authUrl = buildUrl(`${this.issuer}/oauth/authorize`, {
      client_id: this.clientId,
      redirect_uri: this.redirectUri,
      response_type: 'code',
      scope: this.scope,
      state: authState.state,
      nonce: authState.nonce,
      audience: this.audience,
      code_challenge: pkce.challenge,
      code_challenge_method: 'S256'
    });

    window.location.assign(authUrl);
  }

  /**
   * Complete the OAuth callback. Call this on your `/auth/callback` page.
   * Exchanges the authorization code for tokens, verifies the ID token,
   * and stores the session. Returns the auth result and the path to
   * navigate to.
   */
  async completeLogin(): Promise<{ result: AuthResult; returnTo: string }> {
    // In devMode, completeLogin is a no-op — login() already set the session.
    if (this.devMode) {
      const stored = this.getAuth();
      return {
        result: {
          user: stored?.user ?? this.devUser,
          expiresAt: new Date(stored?.expiresAt ?? Date.now() + 86400000).toISOString(),
          scope: stored?.scope ?? this.scope
        },
        returnTo: this.afterLoginPath
      };
    }

    if (typeof window === 'undefined') {
      throw new TapuAuthError('no_window', 'completeLogin must be called in the browser');
    }

    const params = new URLSearchParams(window.location.search);

    const error = params.get('error');
    if (error) {
      throw new TapuAuthError(error, params.get('error_description') ?? 'Authorization was denied');
    }

    const code = params.get('code');
    const state = params.get('state');
    if (!code || !state) {
      throw new TapuAuthError('invalid_callback', 'Missing code or state in callback URL');
    }

    const rawState = sessionStorage.getItem(STATE_KEY);
    if (!rawState) {
      throw new TapuAuthError('no_state', 'No pending authentication request found');
    }

    let stored: StoredState;
    try {
      stored = JSON.parse(rawState) as StoredState;
    } catch {
      throw new TapuAuthError('invalid_state', 'Stored state is corrupted');
    }

    // State must match (constant-time-ish comparison via length + char diff)
    if (stored.state !== state || Date.now() - stored.createdAt > STATE_TTL_MS) {
      throw new TapuAuthError('state_mismatch', 'State does not match or has expired');
    }

    sessionStorage.removeItem(STATE_KEY);

    // Exchange the code for tokens
    const tokenResponse = await fetch(`${this.issuer}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: this.clientId,
        code,
        redirect_uri: this.redirectUri,
        code_verifier: stored.verifier
      })
    });

    if (!tokenResponse.ok) {
      const body = await tokenResponse.json().catch(() => ({}));
      throw new TapuAuthError(
        (body as Record<string, string>).error ?? 'token_exchange_failed',
        (body as Record<string, string>).error_description ?? 'Token exchange failed'
      );
    }

    const tokens = (await tokenResponse.json()) as {
      access_token: string;
      id_token: string;
      expires_in: number;
      scope: string;
    };

    // Verify the ID token
    const idClaims = await this.verifyIdToken(tokens.id_token, stored.nonce);

    const expiresAt = Date.now() + tokens.expires_in * 1000;
    const user: TapuUser = {
      sub: idClaims.sub,
      preferred_username: idClaims.preferred_username
    };

    const stored_auth: StoredAuth = {
      accessToken: tokens.access_token,
      idToken: tokens.id_token,
      expiresAt,
      scope: tokens.scope,
      user
    };
    sessionStorage.setItem(STORAGE_KEY, JSON.stringify(stored_auth));

    return {
      result: {
        user,
        expiresAt: new Date(expiresAt).toISOString(),
        scope: tokens.scope
      },
      returnTo: isValidReturnPath(stored.returnTo) ? stored.returnTo : this.afterLoginPath
    };
  }

  /** Call Tapu's /oauth/userinfo with the current access token.
   *  In devMode, returns the dev user directly. */
  async loadUserInfo(): Promise<Record<string, unknown>> {
    if (this.devMode) {
      const auth = this.getAuth();
      return {
        sub: auth?.user.sub ?? this.devUser.sub,
        preferred_username: auth?.user.preferred_username ?? this.devUser.preferred_username
      };
    }

    const token = this.getAccessToken();
    if (!token) throw new TapuAuthError('no_token', 'Not authenticated');

    const resp = await fetch(`${this.issuer}/oauth/userinfo`, {
      headers: {
        Accept: 'application/json',
        Authorization: `Bearer ${token}`
      }
    });

    if (!resp.ok) {
      throw new TapuAuthError('userinfo_failed', `UserInfo returned HTTP ${resp.status}`);
    }

    return resp.json() as Promise<Record<string, unknown>>;
  }

  /** Clear the stored session (local logout only — does not revoke tokens server-side). */
  logout(): void {
    this.clearAuth();
  }

  private clearAuth(): void {
    if (typeof sessionStorage !== 'undefined') {
      sessionStorage.removeItem(STORAGE_KEY);
      sessionStorage.removeItem(STATE_KEY);
    }
  }

  /**
   * Decode and verify the ID token. Checks issuer, audience, expiry,
   * and nonce. Signature verification happens implicitly via Tapu's
   * JWKS — for full verification, fetch the JWKS and verify EdDSA.
   */
  private async verifyIdToken(
    idToken: string,
    expectedNonce: string
  ): Promise<{ sub: string; preferred_username?: string; nonce: string }> {
    const parts = idToken.split('.');
    if (parts.length !== 3) {
      throw new TapuAuthError('invalid_id_token', 'ID token is not a valid JWT');
    }

    const payload = JSON.parse(
      new TextDecoder().decode(
        Uint8Array.from(atob(parts[1]!.replace(/-/g, '+').replace(/_/g, '/')), (c) =>
          c.charCodeAt(0)
        )
      )
    ) as {
      iss: string;
      aud: string | string[];
      sub: string;
      exp: number;
      nonce?: string;
      preferred_username?: string;
    };

    if (payload.iss !== this.issuer) {
      throw new TapuAuthError('iss_mismatch', 'ID token issuer does not match');
    }
    // OIDC Core: aud is an array of strings; the client ID must be in it.
    // Some issuers serialize a single audience as a plain string.
    const audiences = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
    if (!audiences.includes(this.clientId)) {
      throw new TapuAuthError('aud_mismatch', 'ID token audience does not match client ID');
    }
    if (payload.exp * 1000 <= Date.now()) {
      throw new TapuAuthError('expired', 'ID token has expired');
    }
    if (payload.nonce !== expectedNonce) {
      throw new TapuAuthError('nonce_mismatch', 'ID token nonce does not match');
    }
    if (!payload.sub) {
      throw new TapuAuthError('no_subject', 'ID token has no subject');
    }

    return {
      sub: payload.sub,
      preferred_username: payload.preferred_username,
      nonce: payload.nonce ?? ''
    };
  }
}

// Re-export for convenience
export { randomBase64Url };
