import { describe, it, expect, beforeEach } from 'vitest';
import { TapuDirectAuth } from './auth.ts';

// sessionStorage mock for Node environment
const store = new Map<string, string>();
globalThis.sessionStorage = {
  getItem: (k: string) => store.get(k) ?? null,
  setItem: (k: string, v: string) => void store.set(k, v),
  removeItem: (k: string) => void store.delete(k),
  clear: () => store.clear(),
  key: () => null,
  get length() { return store.size; }
} as Storage;

describe('TapuDirectAuth devMode', () => {
  beforeEach(() => store.clear());

  it('login() creates a session without redirecting', async () => {
    const auth = new TapuDirectAuth({
      issuerUrl: 'http://localhost:8080',
      clientId: 'dev',
      audience: 'my-api',
      devMode: true
    });

    await auth.login('/dashboard');

    expect(auth.isAuthenticated()).toBe(true);
    const stored = auth.getAuth();
    expect(stored?.user.sub).toBe('00000000-0000-0000-0000-000000000001');
    expect(stored?.user.preferred_username).toBe('dev-user');
    expect(stored?.accessToken).toBe('dev-token');
  });

  it('supports custom devUser', async () => {
    const auth = new TapuDirectAuth({
      issuerUrl: 'http://localhost:8080',
      clientId: 'dev',
      audience: 'my-api',
      devMode: true,
      devUser: { sub: 'custom-sub', preferred_username: 'alice' }
    });

    await auth.login();
    expect(auth.getAuth()?.user.preferred_username).toBe('alice');
  });

  it('completeLogin() returns the dev session without OAuth callback', async () => {
    const auth = new TapuDirectAuth({
      issuerUrl: 'http://localhost:8080',
      clientId: 'dev',
      audience: 'my-api',
      devMode: true,
      afterLoginPath: '/home'
    });

    await auth.login();
    const { result, returnTo } = await auth.completeLogin();

    expect(returnTo).toBe('/home');
    expect(result.user.preferred_username).toBe('dev-user');
    expect(result.scope).toBe('openid profile');
  });

  it('loadUserInfo() returns dev user without network call', async () => {
    const auth = new TapuDirectAuth({
      issuerUrl: 'http://localhost:8080',
      clientId: 'dev',
      audience: 'my-api',
      devMode: true
    });

    await auth.login();
    const info = await auth.loadUserInfo();

    expect(info.sub).toBe('00000000-0000-0000-0000-000000000001');
    expect(info.preferred_username).toBe('dev-user');
  });

  it('logout() clears the dev session', async () => {
    const auth = new TapuDirectAuth({
      issuerUrl: 'http://localhost:8080',
      clientId: 'dev',
      audience: 'my-api',
      devMode: true
    });

    await auth.login();
    expect(auth.isAuthenticated()).toBe(true);

    auth.logout();
    expect(auth.isAuthenticated()).toBe(false);
  });

  it('normal mode still requires OAuth flow (no session without callback)', () => {
    const auth = new TapuDirectAuth({
      issuerUrl: 'http://localhost:8080',
      clientId: 'real-client',
      audience: 'my-api'
    });

    expect(auth.isAuthenticated()).toBe(false);
    expect(auth.getAccessToken()).toBeNull();
  });
});
