import { describe, it, expect } from 'vitest';
import {
  randomBase64Url,
  base64UrlEncode,
  base64UrlDecode,
  pkceChallenge,
  isValidReturnPath,
  normalizeIssuer,
  buildUrl
} from './utils.ts';

describe('randomBase64Url', () => {
  it('generates unique values', () => {
    const a = randomBase64Url(32);
    const b = randomBase64Url(32);
    expect(a).not.toBe(b);
  });

  it('generates correct length for 32 bytes (43 chars base64url)', () => {
    expect(randomBase64Url(32)).toHaveLength(43);
  });
});

describe('base64url encode/decode roundtrip', () => {
  it('roundtrips arbitrary bytes', () => {
    const original = new Uint8Array([0, 1, 2, 253, 254, 255, 128, 64]);
    const encoded = base64UrlEncode(original);
    expect(encoded).not.toMatch(/[+/=]/);
    const decoded = base64UrlDecode(encoded);
    expect(decoded).toEqual(original);
  });
});

describe('pkceChallenge', () => {
  it('produces a 43-char base64url SHA-256 hash', async () => {
    const challenge = await pkceChallenge('test-verifier');
    expect(challenge).toHaveLength(43);
    expect(challenge).not.toMatch(/[+/=]/);
  });

  it('is deterministic for the same verifier', async () => {
    const a = await pkceChallenge('same');
    const b = await pkceChallenge('same');
    expect(a).toBe(b);
  });

  it('differs for different verifiers', async () => {
    const a = await pkceChallenge('a');
    const b = await pkceChallenge('b');
    expect(a).not.toBe(b);
  });
});

describe('isValidReturnPath', () => {
  it('accepts safe paths', () => {
    expect(isValidReturnPath('/dashboard')).toBe(true);
    expect(isValidReturnPath('/')).toBe(true);
    expect(isValidReturnPath('/path?q=1')).toBe(true);
  });

  it('rejects protocol-relative URLs', () => {
    expect(isValidReturnPath('//evil.com')).toBe(false);
  });

  it('rejects absolute URLs', () => {
    expect(isValidReturnPath('https://evil.com')).toBe(false);
  });

  it('rejects non-strings', () => {
    expect(isValidReturnPath(null)).toBe(false);
    expect(isValidReturnPath(123)).toBe(false);
    expect(isValidReturnPath(undefined)).toBe(false);
  });
});

describe('normalizeIssuer', () => {
  it('strips trailing slashes', () => {
    expect(normalizeIssuer('https://auth.example.com/')).toBe('https://auth.example.com');
    expect(normalizeIssuer('https://auth.example.com///')).toBe('https://auth.example.com');
  });
});

describe('buildUrl', () => {
  it('appends query params', () => {
    const url = buildUrl('https://auth.example.com/oauth/authorize', {
      client_id: 'abc',
      response_type: 'code'
    });
    expect(url).toContain('client_id=abc');
    expect(url).toContain('response_type=code');
  });
});
