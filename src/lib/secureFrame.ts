// secure_frame_v1 — the phone half, mirroring electron/secureFrame.ts exactly.
// Any drift here is a silent decrypt failure on the desktop, so every constant
// below is copied from the desktop implementation, not re-derived.
import { gcm } from '@noble/ciphers/aes';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import { utf8ToBytes, bytesToUtf8 } from '@noble/hashes/utils';

export const SECURE_FRAME_VERSION = 1;
export const SECURE_FRAME_SCHEMA = 'secure_frame_v1';
export type ChannelRole = 'phone-to-desktop' | 'desktop-to-phone';

export interface SecureFrame {
  v: number;
  senderDeviceId: string;
  receiverDeviceId: string;
  role: ChannelRole;
  epoch: number;
  counter: number;
  opId: string;
  expiresAt: number;
  ciphertext: string;
  iv: string;
  tag: string;
}

const b64 = {
  encode(bytes: Uint8Array): string {
    let s = '';
    for (const byte of bytes) s += String.fromCharCode(byte);
    return globalThis.btoa(s);
  },
  decode(value: string): Uint8Array {
    const s = globalThis.atob(value);
    const out = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
    return out;
  },
};

export function base64UrlToBytes(value: string): Uint8Array {
  const padded = value.replace(/-/g, '+').replace(/_/g, '/');
  return b64.decode(padded + '='.repeat((4 - (padded.length % 4)) % 4));
}

/** HKDF-SHA256 with the desktop's exact salt and info strings. */
export function deriveDirectionalKey(pairingSecret: Uint8Array, role: ChannelRole, epoch: number): Uint8Array {
  return hkdf(sha256, pairingSecret, utf8ToBytes(`epoch:${epoch}`), utf8ToBytes(`apex/${SECURE_FRAME_SCHEMA}/${role}`), 32);
}

/** AAD is a JSON array in a FIXED order; reordering breaks every frame. */
export function associatedData(header: Omit<SecureFrame, 'ciphertext' | 'iv' | 'tag'>): Uint8Array {
  return utf8ToBytes(JSON.stringify([
    SECURE_FRAME_SCHEMA,
    header.v,
    header.senderDeviceId,
    header.receiverDeviceId,
    header.role,
    header.epoch,
    header.counter,
    header.opId,
    header.expiresAt,
  ]));
}

export function sealFrame(input: {
  payload: unknown;
  pairingSecret: Uint8Array;
  senderDeviceId: string;
  receiverDeviceId: string;
  role: ChannelRole;
  epoch: number;
  counter: number;
  opId: string;
  expiresAt: number;
}): SecureFrame {
  const header = {
    v: SECURE_FRAME_VERSION,
    senderDeviceId: input.senderDeviceId,
    receiverDeviceId: input.receiverDeviceId,
    role: input.role,
    epoch: input.epoch,
    counter: input.counter,
    opId: input.opId,
    expiresAt: input.expiresAt,
  };
  const key = deriveDirectionalKey(input.pairingSecret, input.role, input.epoch);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  // noble's GCM appends the 16-byte tag to the ciphertext; the desktop expects
  // them as separate base64 fields, so split before encoding.
  const sealed = gcm(key, iv, associatedData(header)).encrypt(utf8ToBytes(JSON.stringify(input.payload)));
  const tag = sealed.slice(sealed.length - 16);
  const ciphertext = sealed.slice(0, sealed.length - 16);
  return { ...header, ciphertext: b64.encode(ciphertext), iv: b64.encode(iv), tag: b64.encode(tag) };
}

export function openFrame(frame: SecureFrame, pairingSecret: Uint8Array): unknown | null {
  try {
    const key = deriveDirectionalKey(pairingSecret, frame.role, frame.epoch);
    const iv = b64.decode(frame.iv);
    const joined = new Uint8Array([...b64.decode(frame.ciphertext), ...b64.decode(frame.tag)]);
    const header = { ...frame } as Record<string, unknown>;
    delete header.ciphertext; delete header.iv; delete header.tag;
    const plain = gcm(key, iv, associatedData(header as Omit<SecureFrame, 'ciphertext' | 'iv' | 'tag'>)).decrypt(joined);
    return JSON.parse(bytesToUtf8(plain));
  } catch {
    return null;
  }
}
