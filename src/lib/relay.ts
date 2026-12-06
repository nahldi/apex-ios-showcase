// Relay client — mirrors mobile-portal/web/app.js: mint a one-time ticket over
// authenticated HTTPS, then open a CREDENTIAL-FREE WebSocket with that ticket.
// Application frames ride inside secure_frame_v1 envelopes; only transport
// frames (presence/pong/pair.*) are sent in the clear, exactly as the desktop
// expects.
import { RELAY_URL } from './config';
import { currentAccessToken } from './auth';
import { openFrame, sealFrame, type SecureFrame } from './secureFrame';

export interface RelayTicket {
  ticket: string;
  expiresAt: number;
  epoch: number;
  desktopDeviceId: string;
  phoneDeviceId: string;
}

export const clientInstanceId = `ios-${Math.random().toString(36).slice(2, 10)}${Date.now().toString(36)}`;

export async function mintRelayTicket(): Promise<RelayTicket> {
  const accessToken = await currentAccessToken();
  if (!accessToken) throw new Error('Sign in first.');
  const endpoint = new URL(RELAY_URL);
  endpoint.protocol = endpoint.protocol === 'ws:' ? 'http:' : 'https:';
  endpoint.pathname = '/ticket';
  endpoint.search = '';
  endpoint.hash = '';
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15_000);
  try {
    const response = await fetch(endpoint.toString(), {
      method: 'POST',
      headers: { Authorization: `Bearer ${accessToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ role: 'client', clientId: clientInstanceId }),
      signal: controller.signal,
    });
    if (!response.ok) throw new Error(`relay ticket request failed (${response.status})`);
    const raw = await response.json();
    if (!/^[a-f0-9]{64}\.[A-Za-z0-9_-]{40,96}$/.test(String(raw?.ticket || '')) || Number(raw?.expiresAt) <= Date.now()) {
      throw new Error('relay returned an invalid ticket');
    }
    const phoneDeviceId = String(raw.phoneDeviceId || '');
    const desktopDeviceId = String(raw.desktopDeviceId || '');
    const epoch = Number(raw.epoch);
    // The channel secret is bound to these three values. If the relay hands back
    // an identity that is not this client, every later frame would be sealed
    // under a key the desktop cannot derive, and the only symptom would be
    // silence. Fail loudly here instead.
    if (!Number.isFinite(epoch) || epoch <= 0 || !desktopDeviceId || phoneDeviceId !== clientInstanceId) {
      throw new Error('relay returned invalid secure frame authority');
    }
    return { ticket: String(raw.ticket), expiresAt: Number(raw.expiresAt), epoch, desktopDeviceId, phoneDeviceId };
  } finally {
    clearTimeout(timer);
  }
}

type Listener = (payload: any) => void;

/** One live relay connection. Sealed sends, opened receives, counter monotonic. */
export class RelayConnection {
  private ws: WebSocket | null = null;
  private sendCounter = Date.now() * 1000;
  private listeners = new Set<Listener>();

  // The pairing secret is absent on a first run: the pair.* handshake rides the
  // same socket in the clear, and every later application frame is sealed once
  // the secret exists.
  constructor(private ticket: RelayTicket, private pairingSecret: Uint8Array | null) {}

  get paired(): boolean {
    return this.pairingSecret !== null;
  }

  setPairingSecret(secret: Uint8Array): void {
    this.pairingSecret = secret;
  }

  /** Transport frames (pair.request, pair.prove, ping) are sent unsealed. */
  sendRaw(frame: Record<string, unknown>): void {
    if (!this.ws) throw new Error('not connected');
    this.ws.send(JSON.stringify({ v: 1, ...frame, clientId: clientInstanceId }));
  }

  connect(): Promise<void> {
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(`${RELAY_URL}/client?ticket=${encodeURIComponent(this.ticket.ticket)}&v=2`);
      this.ws = ws;
      ws.onopen = () => resolve();
      ws.onerror = () => reject(new Error('relay connection failed'));
      ws.onmessage = (event) => {
        let envelope: unknown;
        try { envelope = JSON.parse(String(event.data)); } catch { return; }
        const frame = envelope as SecureFrame;
        // Transport frames arrive in the clear; application frames are sealed.
        const payload = frame?.ciphertext ? (this.pairingSecret ? openFrame(frame, this.pairingSecret) : null) : envelope;
        if (payload) for (const listener of this.listeners) listener(payload);
      };
    });
  }

  onFrame(listener: Listener): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  send(payload: Record<string, unknown>): void {
    if (!this.ws) throw new Error('not connected');
    if (!this.pairingSecret) throw new Error('phone is not paired');
    this.sendCounter = Math.max(this.sendCounter + 1, Date.now() * 1000);
    const sealed = sealFrame({
      payload,
      pairingSecret: this.pairingSecret as Uint8Array,
      senderDeviceId: this.ticket.phoneDeviceId,
      receiverDeviceId: this.ticket.desktopDeviceId,
      role: 'phone-to-desktop',
      epoch: this.ticket.epoch,
      counter: this.sendCounter,
      opId: typeof payload.id === 'string' ? payload.id.slice(0, 128) : `${Date.now()}-${Math.random().toString(36).slice(2)}`,
      expiresAt: Date.now() + 60_000,
    });
    this.ws.send(JSON.stringify({ ...sealed, clientId: clientInstanceId }));
  }

  close(): void {
    try { this.ws?.close(); } catch {}
    this.ws = null;
    this.listeners.clear();
  }
}
