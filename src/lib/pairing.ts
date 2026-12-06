// Pairing handshake, the phone half. Every constant below is transcribed from
// the shipped implementations (mobile-portal/web/app.js and
// electron/mobileSecureFrame.ts) rather than re-derived: any drift makes the
// grant undecryptable or the proof unverifiable, and both fail silently as
// "pairing was denied".
//
// Apex v6.7.3 removed the desktop code prompt. The relay pipe is already
// authenticated by the account sign-in, so the desktop grants immediately. The
// six-digit code is still derived below because the desktop's challenge commits
// to it, but nothing blocks on a human comparing it.
import { p256 } from '@noble/curves/p256';
import { gcm } from '@noble/ciphers/aes';
import { hkdf } from '@noble/hashes/hkdf';
import { hmac } from '@noble/hashes/hmac';
import { sha256 } from '@noble/hashes/sha256';
import { utf8ToBytes, bytesToUtf8, concatBytes } from '@noble/hashes/utils';

export interface DeviceKeys {
  exchangePrivateKey: Uint8Array;
  exchangePublicKey: Uint8Array;
  signPrivateKey: Uint8Array;
  signPublicKey: Uint8Array;
}

/** The ephemeral ECDH key that only exists for one pair.request/pair.grant
 *  round trip. It is NOT the long-lived device exchange key: the desktop seals
 *  the grant to this key and derives the channel secret from the device key. */
export interface PendingPair {
  nonce: string;
  ephemeralPrivateKey: Uint8Array;
  requestId: string;
  grantKey: Uint8Array | null;
}

function b64urlEncode(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return globalThis.btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64urlDecode(value: string): Uint8Array {
  const padded = value.replace(/-/g, '+').replace(/_/g, '/');
  const s = globalThis.atob(padded + '='.repeat((4 - (padded.length % 4)) % 4));
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

/** Fresh P-256 device identity. Uncompressed (0x04-prefixed) public keys, as
 *  the desktop's `raw.length !== 65 || raw[0] !== 4` check requires. */
export function createDeviceKeys(): DeviceKeys {
  const exchangePrivateKey = p256.utils.randomPrivateKey();
  const signPrivateKey = p256.utils.randomPrivateKey();
  return {
    exchangePrivateKey,
    exchangePublicKey: p256.getPublicKey(exchangePrivateKey, false),
    signPrivateKey,
    signPublicKey: p256.getPublicKey(signPrivateKey, false),
  };
}

export function publicKeyB64(key: Uint8Array): string {
  return b64urlEncode(key);
}

export function serializeDeviceKeys(keys: DeviceKeys): string {
  return JSON.stringify({
    exchangePrivateKey: b64urlEncode(keys.exchangePrivateKey),
    signPrivateKey: b64urlEncode(keys.signPrivateKey),
  });
}

export function deserializeDeviceKeys(raw: string): DeviceKeys {
  const parsed = JSON.parse(raw) as { exchangePrivateKey: string; signPrivateKey: string };
  const exchangePrivateKey = b64urlDecode(parsed.exchangePrivateKey);
  const signPrivateKey = b64urlDecode(parsed.signPrivateKey);
  return {
    exchangePrivateKey,
    exchangePublicKey: p256.getPublicKey(exchangePrivateKey, false),
    signPrivateKey,
    signPublicKey: p256.getPublicKey(signPrivateKey, false),
  };
}

/** Answer `pair.nonce` with the `pair.request` frame the desktop expects. */
export function beginPairing(input: { deviceKeys: DeviceKeys; nonce: string; deviceLabel: string }): {
  frame: Record<string, unknown>;
  pending: PendingPair;
} {
  if (!input.nonce) throw new Error('pairing nonce is missing');
  const ephemeralPrivateKey = p256.utils.randomPrivateKey();
  return {
    frame: {
      v: 1,
      t: 'pair.request',
      clientPublicKey: b64urlEncode(p256.getPublicKey(ephemeralPrivateKey, false)),
      deviceSigningPublicKey: b64urlEncode(input.deviceKeys.signPublicKey),
      deviceExchangePublicKey: b64urlEncode(input.deviceKeys.exchangePublicKey),
      deviceLabel: input.deviceLabel.slice(0, 80),
    },
    pending: { nonce: input.nonce, ephemeralPrivateKey, requestId: '', grantKey: null },
  };
}

/** `pair.challenge`: derive the grant key from the ephemeral ECDH secret and
 *  return the six-digit code the desktop committed to. */
export function acceptPairChallenge(input: {
  pending: PendingPair;
  requestId: string;
  desktopPublicKey: string;
}): { pending: PendingPair; code: string } {
  if (!input.requestId || !input.desktopPublicKey) throw new Error('unexpected pairing challenge');
  const shared = p256.getSharedSecret(input.pending.ephemeralPrivateKey, b64urlDecode(input.desktopPublicKey), true).slice(1);
  const digest = sha256(concatBytes(utf8ToBytes('apex/mobile-pair-code/v1\0'), utf8ToBytes(input.requestId), shared));
  const codeValue = (((digest[0] * 256 + digest[1]) * 256 + digest[2]) * 256 + digest[3]) >>> 0;
  const grantKey = hkdf(sha256, shared, utf8ToBytes(input.requestId), utf8ToBytes('apex/mobile-pair-grant/v1'), 32);
  return {
    pending: { ...input.pending, requestId: input.requestId, grantKey },
    code: String(codeValue % 1000000).padStart(6, '0'),
  };
}

/** `pair.grant`: AES-256-GCM with the requestId as additional data. */
export function openPairGrant(input: {
  pending: PendingPair;
  requestId: string;
  iv: string;
  ciphertext: string;
}): Record<string, unknown> {
  if (!input.pending.grantKey || input.requestId !== input.pending.requestId) throw new Error('unexpected pairing grant');
  const plain = gcm(input.pending.grantKey, b64urlDecode(input.iv), utf8ToBytes(input.pending.requestId)).decrypt(b64urlDecode(input.ciphertext));
  return JSON.parse(bytesToUtf8(plain));
}

/** The long-lived channel secret: ECDH between the DEVICE exchange key and the
 *  desktop's, then HMAC-SHA256 over the exact ordered tuple the PWA uses. */
export function deriveChannelSecret(input: {
  deviceKeys: DeviceKeys;
  desktopExchangePublicKey: string;
  phoneDeviceId: string;
  epoch: number;
  desktopDeviceId: string;
}): Uint8Array {
  const shared = p256.getSharedSecret(input.deviceKeys.exchangePrivateKey, b64urlDecode(input.desktopExchangePublicKey), true).slice(1);
  return hmac(sha256, shared, utf8ToBytes(JSON.stringify([
    'apex/mobile-device-channel/v2',
    input.phoneDeviceId,
    input.epoch,
    input.desktopDeviceId,
  ])));
}

/** `pair.prove`: ECDSA P-256 over SHA-256, IEEE P1363 (raw r||s), which is what
 *  the desktop's `dsaEncoding: 'ieee-p1363'` verifier accepts. */
export function pairingProof(input: {
  deviceKeys: DeviceKeys;
  nonce: string;
  phoneDeviceId: string;
  epoch: number;
  desktopDeviceId: string;
}): string {
  const payload = utf8ToBytes(JSON.stringify([
    'apex/mobile-device-proof/v2',
    String(input.nonce || ''),
    input.phoneDeviceId,
    input.epoch,
    input.desktopDeviceId,
  ]));
  const signature = p256.sign(sha256(payload), input.deviceKeys.signPrivateKey);
  return b64urlEncode(signature.toCompactRawBytes());
}

export { b64urlEncode, b64urlDecode };
