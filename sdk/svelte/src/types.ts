/**
 * Shared types for tapu-svelte-auth.
 */

/** The authenticated user's identity as returned by Tapu. */
export interface TapuUser {
  /** The immutable Tapu user subject (UUID). Use this as the user reference in your app. */
  sub: string;
  /** Username, present only when the `profile` scope was granted. */
  preferred_username?: string;
}

/** Result of a successful authentication. */
export interface AuthResult {
  user: TapuUser;
  /** ISO 8601 expiry timestamp of the session/token. */
  expiresAt: string;
  /** Granted OAuth scopes (space-separated string). */
  scope: string;
}

/** Configuration shared by both auth strategies. */
export interface TapuConfig {
  /** Base URL of the Tapu IAM server, e.g. "https://auth.example.com". */
  issuerUrl: string;
  /** OAuth client ID registered in Tapu. */
  clientId: string;
  /** The service audience registered in Tapu, e.g. "my-api". */
  audience: string;
  /** OAuth scopes to request. Defaults to "openid profile". */
  scope?: string;
}

/** Error thrown by auth operations. */
export class TapuAuthError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = 'TapuAuthError';
    this.code = code;
  }
}
