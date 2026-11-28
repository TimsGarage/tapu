import { createBackendAuth } from '@tapu/svelte-auth/backend';
import { apiBaseUrl } from './config.ts';

export const auth = createBackendAuth({
  apiBaseUrl,
  authPrefix: '/auth',
  apiPrefix: '/api',
  afterLoginPath: '/'
});
