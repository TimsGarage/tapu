import { randomBase64Url, pkceChallenge } from '../utils.ts';

/**
 * PKCE (Proof Key for Key Code Exchange) helpers for the
 * Authorization Code flow with S256.
 */

export interface PkcePair {
  verifier: string;
  challenge: string;
}

/** Generate a PKCE verifier + S256 challenge pair. */
export async function generatePkce(): Promise<PkcePair> {
  const verifier = randomBase64Url(32);
  const challenge = await pkceChallenge(verifier);
  return { verifier, challenge };
}

export interface AuthState {
  state: string;
  nonce: string;
  verifier: string;
  challenge: string;
  returnTo: string;
  createdAt: number;
}

/** Generate the state + nonce for an authorization request. */
export function generateAuthState(returnTo: string): Omit<AuthState, 'verifier' | 'challenge'> {
  return {
    state: randomBase64Url(32),
    nonce: randomBase64Url(32),
    returnTo,
    createdAt: Date.now()
  };
}
