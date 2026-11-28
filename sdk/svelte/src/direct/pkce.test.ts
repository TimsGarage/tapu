import { describe, it, expect } from 'vitest';
import { generatePkce, generateAuthState } from './pkce.ts';

describe('generatePkce', () => {
  it('returns a verifier and challenge', async () => {
    const pkce = await generatePkce();
    expect(pkce.verifier).toHaveLength(43);
    expect(pkce.challenge).toHaveLength(43);
    expect(pkce.verifier).not.toBe(pkce.challenge);
  });

  it('generates unique pairs', async () => {
    const a = await generatePkce();
    const b = await generatePkce();
    expect(a.verifier).not.toBe(b.verifier);
  });
});

describe('generateAuthState', () => {
  it('returns state, nonce, and returnTo', () => {
    const s = generateAuthState('/dashboard');
    expect(s.state).toHaveLength(43);
    expect(s.nonce).toHaveLength(43);
    expect(s.returnTo).toBe('/dashboard');
    expect(s.createdAt).toBeGreaterThan(0);
  });
});
