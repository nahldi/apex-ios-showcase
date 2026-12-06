import { useState } from 'react';
import { ActivityIndicator, Pressable, StyleSheet, Text, TextInput, View } from 'react-native';
import { signIn } from '../lib/auth';

export function Login({ onSignedIn }: { onSignedIn: () => void }) {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function submit() {
    setBusy(true);
    setError('');
    try {
      await signIn(email.trim(), password);
      onSignedIn();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Sign-in failed');
    } finally {
      setBusy(false);
    }
  }

  return (
    <View style={styles.root}>
      <Text style={styles.title}>Apex</Text>
      <Text style={styles.sub}>Sign in with your Apex account</Text>
      <TextInput
        style={styles.input}
        value={email}
        onChangeText={setEmail}
        placeholder="Email"
        placeholderTextColor="#6f6a63"
        autoCapitalize="none"
        keyboardType="email-address"
        autoComplete="email"
      />
      <TextInput
        style={styles.input}
        value={password}
        onChangeText={setPassword}
        placeholder="Password"
        placeholderTextColor="#6f6a63"
        secureTextEntry
        autoComplete="password"
      />
      {!!error && <Text style={styles.error}>{error}</Text>}
      <Pressable style={[styles.button, busy && styles.buttonBusy]} onPress={submit} disabled={busy}>
        {busy ? <ActivityIndicator color="#100f0d" /> : <Text style={styles.buttonText}>Sign in</Text>}
      </Pressable>
    </View>
  );
}

const styles = StyleSheet.create({
  root: { flex: 1, backgroundColor: '#100f0d', padding: 24, justifyContent: 'center', gap: 12 },
  title: { color: '#f5efe6', fontSize: 34, fontWeight: '700' },
  sub: { color: '#8d867d', fontSize: 14, marginBottom: 12 },
  input: {
    backgroundColor: '#1a1815', borderColor: '#2b2823', borderWidth: 1, borderRadius: 12,
    paddingHorizontal: 14, paddingVertical: 12, color: '#f5efe6', fontSize: 16,
  },
  error: { color: '#e5714f', fontSize: 13 },
  button: { backgroundColor: '#e0a33c', borderRadius: 12, paddingVertical: 14, alignItems: 'center', marginTop: 8 },
  buttonBusy: { opacity: 0.7 },
  buttonText: { color: '#100f0d', fontSize: 16, fontWeight: '700' },
});
