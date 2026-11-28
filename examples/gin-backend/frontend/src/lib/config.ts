import { env } from '$env/dynamic/public';

// In dev, the Vite proxy forwards /api and /auth to the Gin backend.
// In production, set PUBLIC_API_BASE_URL to your backend's origin.
export const apiBaseUrl = (env.PUBLIC_API_BASE_URL ?? '').replace(/\/+$/, '');
