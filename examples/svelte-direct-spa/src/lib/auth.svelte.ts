import { createDirectAuth } from '@timsgarage/svelte-auth/direct';
import { config, devMode } from './config.ts';

export const auth = createDirectAuth({
  issuerUrl: config.issuerUrl,
  clientId: config.clientId,
  audience: config.audience,
  redirectUri: `${config.appOrigin}/auth/callback`,
  afterLoginPath: '/',
  // Set PUBLIC_DEV_MODE=true in .env to skip the real Tapu OAuth flow.
  devMode
});
