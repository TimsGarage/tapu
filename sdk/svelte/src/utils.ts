/**
 * Shared utilities: base64url encoding, random generation, URL helpers.
 * Uses the Web Crypto API — no external dependencies.
 */

/** Generate a cryptographically random base64url string. */
export function randomBase64Url(bytes: number): string {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return base64UrlEncode(buf);
}

/** Encode a Uint8Array as base64url (no padding). */
export function base64UrlEncode(data: Uint8Array): string {
  const bin = Array.from(data, (b) => String.fromCharCode(b)).join('');
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** Decode a base64url string to a Uint8Array. */
export function base64UrlDecode(input: string): Uint8Array {
  const padded = input.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(padded + '==='.slice((padded.length + 3) % 4));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

/** Compute the S256 PKCE code challenge for a verifier. */
export async function pkceChallenge(verifier: string): Promise<string> {
  const data = new TextEncoder().encode(verifier);
  const digest = await crypto.subtle.digest('SHA-256', data);
  return base64UrlEncode(new Uint8Array(digest));
}

/** Validate that a return path is a safe same-origin path (not `//evil.com`). */
export function isValidReturnPath(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.startsWith('/') &&
    !value.startsWith('//') &&
    value.length <= 2048
  );
}

/** Normalize the issuer URL (strip trailing slash). */
export function normalizeIssuer(url: string): string {
  return url.trim().replace(/\/+$/, '');
}

/** Build a URL with query parameters. */
export function buildUrl(base: string, params: Record<string, string>): string {
  const url = new URL(base);
  for (const [key, value] of Object.entries(params)) {
    url.searchParams.set(key, value);
  }
  return url.toString();
}
