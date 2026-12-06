// Supabase email/password auth — the same account used on the web portal.
// The session persists in AsyncStorage so the app opens signed in.
import 'react-native-url-polyfill/auto';
import AsyncStorage from '@react-native-async-storage/async-storage';
import { createClient } from '@supabase/supabase-js';
import { CONFIGURATION_ERROR, SUPABASE_ANON_KEY, SUPABASE_URL } from './config';

export const supabase = CONFIGURATION_ERROR ? null : createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
  auth: {
    storage: AsyncStorage,
    autoRefreshToken: true,
    persistSession: true,
    // No URL session detection: this is a native app, not a browser redirect.
    detectSessionInUrl: false,
  },
});

export async function signIn(email: string, password: string) {
  if (!supabase) throw new Error(CONFIGURATION_ERROR ?? 'Backend is not configured.');
  const { data, error } = await supabase.auth.signInWithPassword({ email, password });
  if (error) throw new Error(error.message);
  return data.session;
}

export async function currentAccessToken(): Promise<string | null> {
  if (!supabase) return null;
  const { data } = await supabase.auth.getSession();
  return data.session?.access_token ?? null;
}

export async function signOut() {
  if (!supabase) return;
  await supabase.auth.signOut();
}
