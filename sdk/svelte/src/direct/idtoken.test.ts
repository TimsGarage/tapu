import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { TapuDirectAuth, TapuAuthError } from './auth.ts';

const store = new Map<string, string>();
globalThis.sessionStorage = {
  getItem: (k: string) => store.get(k) ?? null,
  setItem: (k: string, v: string) => void store.set(k, v),
  removeItem: (k: string) => void store.delete(k),
  clear: () => store.clear(),
  key: () => null,
  get length() { return store.size; }
} as Storage;

const CLIENT_ID = 'nff7CHBCWikpQ0okK3e1LcLq6au02BQ_Z4o8zKFlLnw';

function idToken(aud: unknown): string {
  const payload = {
    iss: 'https://auth.example',
    aud,
    sub: 'user-1',
    exp: Math.floor(Date.now() / 1000) + 300,
    nonce: 'nonce-1'
  };
  const enc = (o: unknown) =>
    btoa(JSON.stringify(o)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  return `${enc({ alg: 'EdDSA' })}.${enc(payload)}.sig`;
}

async function runCallback(auth: TapuDirectAuth, aud: unknown) {
  store.set('tapu.direct.state', JSON.stringify({
    state: 'state-1',
    verifier: 'verifier-1',
    nonce: 'nonce-1',
    returnTo: '/',
    createdAt: Date.now()
  }));
  vi.stubGlobal('window', {
    location: { search: '?code=code-1&state=state-1', assign: () => {} }
  });
  vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({
    access_token: 'at',
    id_token: idToken(aud),
    expires_in: 300,
    scope: 'openid profile'
  }), { status: 200, headers: { 'Content-Type': 'application/json' } })));
  return auth.completeLogin();
}

describe('TapuDirectAuth ID token aud validation', () => {
  beforeEach(() => store.clear());
  afterEach(() => vi.unstubAllGlobals());

  it('accepts aud as an array containing the client ID (tapu serializes single aud as array)', async () => {
    const auth = new TapuDirectAuth({
      issuerUrl: 'https://auth.example',
      clientId: CLIENT_ID,
      audience: 'task-tracker-api',
      redirectUri: 'http://localhost:5173/auth/callback'
    });
    const { result } = await runCallback(auth, [CLIENT_ID]);
    expect(result.user.sub).toBe('user-1');
  });

  it('accepts aud as a plain string', async () => {
    const auth = new TapuDirectAuth({
      issuerUrl: 'https://auth.example',
      clientId: CLIENT_ID,
      audience: 'task-tracker-api',
      redirectUri: 'http://localhost:5173/auth/callback'
    });
    const { result } = await runCallback(auth, CLIENT_ID);
    expect(result.user.sub).toBe('user-1');
  });

  it('rejects aud that does not contain the client ID', async () => {
    const auth = new TapuDirectAuth({
      issuerUrl: 'https://auth.example',
      clientId: CLIENT_ID,
      audience: 'task-tracker-api',
      redirectUri: 'http://localhost:5173/auth/callback'
    });
    await expect(runCallback(auth, ['some-other-api'])).rejects.toThrow(TapuAuthError);
    await expect(runCallback(auth, ['some-other-api'])).rejects.toMatchObject({ code: 'aud_mismatch' });
  });
});
