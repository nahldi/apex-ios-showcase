import { useCallback, useEffect, useRef, useState } from 'react';
import { SafeAreaProvider, SafeAreaView } from 'react-native-safe-area-context';
import { StatusBar } from 'expo-status-bar';
import { Text } from 'react-native';
import { supabase } from './src/lib/auth';
import { CONFIGURATION_ERROR } from './src/lib/config';
import { mintRelayTicket, RelayConnection, type RelayTicket } from './src/lib/relay';
import { base64UrlToBytes } from './src/lib/secureFrame';
import {
  acceptPairChallenge,
  beginPairing,
  b64urlEncode,
  createDeviceKeys,
  deriveChannelSecret,
  deserializeDeviceKeys,
  openPairGrant,
  pairingProof,
  serializeDeviceKeys,
  type DeviceKeys,
  type PendingPair,
} from './src/lib/pairing';
import { Login } from './src/screens/Login';
import { Sessions, type SessionMeta } from './src/screens/Sessions';
import { Chat, type ChatMessage } from './src/screens/Chat';
import AsyncStorage from '@react-native-async-storage/async-storage';

const PAIRING_SECRET_KEY = 'apex.pairingSecret';
const DEVICE_KEYS_KEY = 'apex.deviceKeys';

interface StoredPairing {
  secret: string;
  epoch: number;
  desktopDeviceId: string;
  phoneDeviceId: string;
}

/** The stored secret is scoped to one authority; anything else is discarded. */
async function loadPairingSecret(ticket: RelayTicket): Promise<Uint8Array | null> {
  const raw = await AsyncStorage.getItem(PAIRING_SECRET_KEY);
  if (!raw) return null;
  try {
    const stored = JSON.parse(raw) as StoredPairing;
    if (stored.epoch !== ticket.epoch
      || stored.desktopDeviceId !== ticket.desktopDeviceId
      || stored.phoneDeviceId !== ticket.phoneDeviceId) {
      await AsyncStorage.removeItem(PAIRING_SECRET_KEY);
      return null;
    }
    return base64UrlToBytes(stored.secret);
  } catch {
    await AsyncStorage.removeItem(PAIRING_SECRET_KEY);
    return null;
  }
}

// The device identity outlives every pairing: the desktop remembers the signing
// key, so reusing it lets a relaunch prove itself instead of re-pairing.
async function loadDeviceKeys(): Promise<DeviceKeys> {
  const stored = await AsyncStorage.getItem(DEVICE_KEYS_KEY);
  if (stored) {
    try { return deserializeDeviceKeys(stored); } catch {}
  }
  const fresh = createDeviceKeys();
  await AsyncStorage.setItem(DEVICE_KEYS_KEY, serializeDeviceKeys(fresh));
  return fresh;
}

export default function App() {
  const [signedIn, setSignedIn] = useState<boolean | null>(null);
  const [status, setStatus] = useState('offline');
  const [sessions, setSessions] = useState<SessionMeta[]>([]);
  const [openId, setOpenId] = useState<string | null>(null);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [streaming, setStreaming] = useState(false);
  const relayRef = useRef<RelayConnection | null>(null);

  useEffect(() => {
    const client = supabase;
    if (!client) return;
    client.auth.getSession().then(({ data }) => setSignedIn(!!data.session));
    const { data: sub } = client.auth.onAuthStateChange((_e, session) => setSignedIn(!!session));
    return () => sub.subscription.unsubscribe();
  }, []);

  const connect = useCallback(async () => {
    try {
      setStatus('connecting');
      const ticket = await mintRelayTicket();
      const deviceKeys = await loadDeviceKeys();
      // The pairing secret is established once by the pair.* handshake and then
      // reused; v6.7.3 removed the desktop code prompt, so a first run completes
      // without any confirmation on the PC.
      //
      // The secret is only valid for the exact authority it was derived under.
      // A rotated epoch (that is how the desktop revokes a phone) or a different
      // desktop device makes it undecryptable, so a mismatch discards it and
      // pairs again instead of failing silently forever.
      const stored = await loadPairingSecret(ticket);
      const relay = new RelayConnection(ticket, stored);
      relayRef.current = relay;
      let pending: PendingPair | null = null;
      const activate = () => {
        setStatus('online');
        relay.send({ t: 'sessions.list' });
      };
      relay.onFrame((frame) => {
        // pair.* frames ride in the clear and are answered before any sealed
        // application frame can be sent.
        if (frame?.t === 'pair.nonce') {
          const nonce = String(frame.nonce || '');
          if (relay.paired) {
            relay.sendRaw({ t: 'pair.prove', proof: pairingProof({ deviceKeys, nonce, phoneDeviceId: ticket.phoneDeviceId, epoch: ticket.epoch, desktopDeviceId: ticket.desktopDeviceId }) });
          } else {
            setStatus('pairing');
            const started = beginPairing({ deviceKeys, nonce, deviceLabel: 'Apex iOS' });
            pending = started.pending;
            relay.sendRaw(started.frame);
          }
          return;
        }
        if (frame?.t === 'pair.challenge') {
          if (!pending) return;
          // The code is derived to keep the transcript identical to the PWA's,
          // but nothing waits on a human comparing it.
          pending = acceptPairChallenge({ pending, requestId: String(frame.requestId || ''), desktopPublicKey: String(frame.desktopPublicKey || '') }).pending;
          return;
        }
        if (frame?.t === 'pair.grant') {
          if (!pending) return;
          try {
            const grant = openPairGrant({ pending, requestId: String(frame.requestId || ''), iv: String(frame.iv || ''), ciphertext: String(frame.ciphertext || '') }) as Record<string, any>;
            if (grant.epoch !== ticket.epoch || grant.desktopDeviceId !== ticket.desktopDeviceId || grant.phoneDeviceId !== ticket.phoneDeviceId) {
              throw new Error('pairing grant authority mismatch');
            }
            const secret = deriveChannelSecret({
              deviceKeys,
              desktopExchangePublicKey: String(grant.desktopExchangePublicKey || ''),
              phoneDeviceId: ticket.phoneDeviceId,
              epoch: ticket.epoch,
              desktopDeviceId: ticket.desktopDeviceId,
            });
            relay.setPairingSecret(secret);
            void AsyncStorage.setItem(PAIRING_SECRET_KEY, JSON.stringify({
              secret: b64urlEncode(secret),
              epoch: ticket.epoch,
              desktopDeviceId: ticket.desktopDeviceId,
              phoneDeviceId: ticket.phoneDeviceId,
            } satisfies StoredPairing));
            relay.sendRaw({ t: 'pair.prove', proof: pairingProof({ deviceKeys, nonce: pending.nonce, phoneDeviceId: ticket.phoneDeviceId, epoch: ticket.epoch, desktopDeviceId: ticket.desktopDeviceId }) });
          } catch (error) {
            setStatus(error instanceof Error ? error.message : 'pairing failed');
          }
          return;
        }
        if (frame?.t === 'pair.ready') { activate(); return; }
        if (frame?.t === 'pair.denied') {
          // A rejected proof means the desktop dropped this device's authority;
          // discard the stale secret so the next nonce starts a clean pairing.
          if (String(frame.reason || '') === 'device proof was rejected') {
            void AsyncStorage.removeItem(PAIRING_SECRET_KEY);
          }
          setStatus(String(frame.reason || 'pairing was denied'));
          return;
        }
        if (frame?.t === 'sessions.list.result') setSessions(frame.sessions || []);
        if (frame?.t === 'history.result') {
          setMessages((frame.messages || []).map((m: any, i: number) => ({
            id: String(m.id ?? i), role: m.role, text: String(m.text ?? m.content ?? ''), error: m.error ?? null,
          })));
        }
        if (frame?.t === 'delta') {
          setStreaming(true);
          setMessages((prev) => {
            const last = prev[prev.length - 1];
            if (last && last.role === 'assistant' && last.streaming) {
              return [...prev.slice(0, -1), { ...last, text: last.text + String(frame.text || '') }];
            }
            return [...prev, { id: `s${Date.now()}`, role: 'assistant', text: String(frame.text || ''), streaming: true }];
          });
        }
        if (frame?.t === 'done' || frame?.t === 'turn.end') {
          setStreaming(false);
          setMessages((prev) => prev.map((m) => (m.streaming ? { ...m, streaming: false } : m)));
        }
      });
      await relay.connect();
      // The desktop opens with pair.nonce; the listener above drives the rest and
      // flips to online on pair.ready.
      setStatus(relay.paired ? 'proving' : 'pairing');
    } catch (e) {
      setStatus(e instanceof Error ? e.message : 'offline');
    }
  }, []);

  useEffect(() => { if (signedIn) void connect(); return () => relayRef.current?.close(); }, [signedIn, connect]);

  if (CONFIGURATION_ERROR) return (
    <SafeAreaProvider>
      <StatusBar style="light" />
      <SafeAreaView style={{ flex: 1, backgroundColor: '#100f0d', padding: 24, justifyContent: 'center' }}>
        <Text style={{ color: '#f2ede7', fontSize: 24, marginBottom: 12 }}>Set up your connection</Text>
        <Text style={{ color: '#c8beb2', fontSize: 16, lineHeight: 24 }}>
          This build has not been connected to a backend. Follow the project's setup instructions, then restart or rebuild the app.
        </Text>
      </SafeAreaView>
    </SafeAreaProvider>
  );

  if (signedIn === null) return <SafeAreaProvider><SafeAreaView style={{ flex: 1, backgroundColor: '#100f0d' }} /></SafeAreaProvider>;

  return (
    <SafeAreaProvider>
      <StatusBar style="light" />
      <SafeAreaView style={{ flex: 1, backgroundColor: '#100f0d' }}>
        {!signedIn ? (
          <Login onSignedIn={() => setSignedIn(true)} />
        ) : openId ? (
          <Chat
            title={sessions.find((s) => s.id === openId)?.title || 'Session'}
            messages={messages}
            streaming={streaming}
            onBack={() => { setOpenId(null); setMessages([]); }}
            onStop={() => relayRef.current?.send({ t: 'session.stop', sessionId: openId })}
            onSend={(text) => {
              setMessages((prev) => [...prev, { id: `u${Date.now()}`, role: 'user', text }]);
              relayRef.current?.send({ t: 'message.send', sessionId: openId, text });
            }}
          />
        ) : (
          <Sessions
            sessions={sessions}
            status={status}
            onOpen={(id) => {
              setOpenId(id);
              setMessages([]);
              relayRef.current?.send({ t: 'session.open', sessionId: id });
            }}
          />
        )}
      </SafeAreaView>
    </SafeAreaProvider>
  );
}
