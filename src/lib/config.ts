// Public client settings, inlined by Expo when the app is bundled.
// Never put a Supabase service-role key, provider secret, or user token here.
// See .env.example and README.md for deployment setup.
export const SUPABASE_URL = (process.env.EXPO_PUBLIC_SUPABASE_URL ?? '').trim().replace(/\/+$/, '');
export const SUPABASE_ANON_KEY = (process.env.EXPO_PUBLIC_SUPABASE_ANON_KEY ?? '').trim();
export const RELAY_URL = (process.env.EXPO_PUBLIC_RELAY_URL ?? '').trim().replace(/\/+$/, '');

function isSecureOrigin(value: string, protocol: 'https:' | 'wss:'): boolean {
  try {
    const url = new URL(value);
    return url.protocol === protocol
      && !url.username && !url.password && !url.search && !url.hash
      && url.pathname === '/';
  } catch {
    return false;
  }
}

// An unconfigured checkout renders setup guidance without creating an auth
// client or opening a connection to somebody else's infrastructure.
export const CONFIGURATION_ERROR = !SUPABASE_URL || !SUPABASE_ANON_KEY || !RELAY_URL
  ? 'Configure the public backend settings in .env before starting or building the app.'
  : !isSecureOrigin(SUPABASE_URL, 'https:') || !isSecureOrigin(RELAY_URL, 'wss:')
    ? 'Use an HTTPS Supabase origin and a WSS relay origin, without credentials, paths, or query parameters.'
    : null;
