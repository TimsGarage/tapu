import { env } from '$env/dynamic/public';

// Dev defaults so the app starts without a .env file.
// Override by creating a .env from .env.example with your real Tapu details.
const defaults: Record<string, string> = {
  PUBLIC_TAPU_ISSUER_URL: 'http://127.0.0.1:8080',
  PUBLIC_TAPU_CLIENT_ID: 'dev-client',
  PUBLIC_TAPU_AUDIENCE: 'my-spa-api',
  PUBLIC_APP_ORIGIN: 'http://127.0.0.1:5173'
};

function get(name: string): string {
  return (env[name] ?? defaults[name] ?? '').trim();
}

function requiredUrl(name: string): string {
  const v = get(name).replace(/\/+$/, '');
  if (!v) throw new Error(`Missing required env var: ${name}`);
  return v;
}

function required(name: string): string {
  const v = get(name);
  if (!v) throw new Error(`Missing required env var: ${name}`);
  return v;
}

export const config = {
  issuerUrl: requiredUrl('PUBLIC_TAPU_ISSUER_URL'),
  clientId: required('PUBLIC_TAPU_CLIENT_ID'),
  audience: required('PUBLIC_TAPU_AUDIENCE'),
  appOrigin: requiredUrl('PUBLIC_APP_ORIGIN')
};

/** Dev mode: set PUBLIC_DEV_MODE=true to skip real Tapu auth (local dev only). */
export const devMode = (env.PUBLIC_DEV_MODE ?? '').toLowerCase() === 'true';
