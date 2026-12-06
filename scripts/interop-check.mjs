// Prove the phone half is wire-compatible with the shipped Apex desktop crypto:
// the pairing grant, the channel secret, the device proof, and secure_frame_v1
// in both directions. This runs the REAL electron modules from the Apex repo,
// so a drift in either half fails here instead of on a phone with no debugger.
//
//   node scripts/interop-check.mjs [path-to-apex-repo]
//
// Default Apex repo path is ../apex-showcase next to this project.
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
import path from 'node:path';
import os from 'node:os';
import fs from 'node:fs';
import crypto from 'node:crypto';

const phoneRoot = path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')), '..');
const desktopRoot = path.resolve(process.argv[2] || path.join(phoneRoot, '..', 'apex-showcase'));
if (!fs.existsSync(path.join(desktopRoot, 'electron', 'secureFrame.ts'))) {
  console.error(`cannot find the Apex desktop repo at ${desktopRoot}; pass its path as argv[1]`);
  process.exit(2);
}

const require2 = createRequire(path.join(phoneRoot, 'package.json'));
const esbuild = require2('esbuild');
const out = fs.mkdtempSync(path.join(os.tmpdir(), 'apex-interop-'));

// React Native supplies these; Node needs them spelled out.
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');
if (!globalThis.crypto?.getRandomValues) globalThis.crypto = crypto.webcrypto;

async function bundle(entry, root, name) {
  const file = path.join(out, `${name}.mjs`);
  await esbuild.build({
    entryPoints: [entry], outfile: file, bundle: true, format: 'esm', platform: 'node',
    absWorkingDir: root, logLevel: 'silent',
  });
  return import(pathToFileURL(file).href);
}

const phonePairing = await bundle(path.join(phoneRoot, 'src/lib/pairing.ts'), phoneRoot, 'phone-pairing');
const phoneFrame = await bundle(path.join(phoneRoot, 'src/lib/secureFrame.ts'), phoneRoot, 'phone-frame');
const desktopMobile = await bundle(path.join(desktopRoot, 'electron/mobileSecureFrame.ts'), desktopRoot, 'desktop-mobile');
const desktopFrame = await bundle(path.join(desktopRoot, 'electron/secureFrame.ts'), desktopRoot, 'desktop-frame');

const checks = [];
const check = (ok, label) => { checks.push([!!ok, label]); };

// 1) pair.request -> pair.challenge: the derived code must match the desktop's.
const deviceKeys = phonePairing.createDeviceKeys();
const nonce = 'nonce-fixture-123';
const started = phonePairing.beginPairing({ deviceKeys, nonce, deviceLabel: 'Apex iOS' });
check(started.frame.t === 'pair.request', 'phone emits pair.request');
const offer = desktopMobile.createMobilePairingOffer(String(started.frame.clientPublicKey));
const challenged = phonePairing.acceptPairChallenge({
  pending: started.pending, requestId: offer.requestId, desktopPublicKey: offer.desktopPublicKey,
});
check(challenged.code === offer.code, `pairing code matches (${challenged.code} vs ${offer.code})`);

// 2) pair.grant: the desktop seals it, the phone must open it.
const desktopExchange = crypto.createECDH('prime256v1');
desktopExchange.generateKeys();
const epoch = 7;
const desktopDeviceId = 'desktop-device-fixture';
const phoneDeviceId = 'phone-device-fixture';
const grantPayload = {
  epoch,
  desktopDeviceId,
  phoneDeviceId,
  desktopExchangePublicKey: desktopExchange.getPublicKey().toString('base64url'),
};
const sealedGrant = offer.encryptGrant(grantPayload);
const openedGrant = phonePairing.openPairGrant({
  pending: challenged.pending, requestId: offer.requestId, iv: sealedGrant.iv, ciphertext: sealedGrant.ciphertext,
});
check(openedGrant.desktopExchangePublicKey === grantPayload.desktopExchangePublicKey, 'phone opens the sealed grant');

// 3) The long-lived channel secret must be byte-identical on both halves.
const phoneSecret = phonePairing.deriveChannelSecret({
  deviceKeys,
  desktopExchangePublicKey: String(openedGrant.desktopExchangePublicKey),
  phoneDeviceId, epoch, desktopDeviceId,
});
const desktopShared = desktopExchange.computeSecret(
  Buffer.from(phonePairing.publicKeyB64(deviceKeys.exchangePublicKey), 'base64url'),
);
const desktopSecret = crypto.createHmac('sha256', desktopShared)
  .update(JSON.stringify(['apex/mobile-device-channel/v2', phoneDeviceId, epoch, desktopDeviceId]), 'utf8')
  .digest();
check(Buffer.from(phoneSecret).equals(desktopSecret), 'channel secrets match');

// 4) pair.prove: the desktop's ECDSA verifier must accept the phone signature,
//    and must reject one minted for a different nonce.
const proof = phonePairing.pairingProof({ deviceKeys, nonce, phoneDeviceId, epoch, desktopDeviceId });
check(desktopMobile.verifyMobilePairingProof({
  nonce, clientId: phoneDeviceId, epoch, desktopDeviceId,
  deviceSigningPublicKey: phonePairing.publicKeyB64(deviceKeys.signPublicKey), proof,
}), 'desktop verifies the phone device proof');
check(!desktopMobile.verifyMobilePairingProof({
  nonce: 'different-nonce', clientId: phoneDeviceId, epoch, desktopDeviceId,
  deviceSigningPublicKey: phonePairing.publicKeyB64(deviceKeys.signPublicKey), proof,
}), 'a proof for another nonce is rejected');

// 5) secure_frame_v1, both directions, plus tamper rejection on each side.
const phoneSealed = phoneFrame.sealFrame({
  payload: { t: 'sessions.list' },
  pairingSecret: phoneSecret,
  senderDeviceId: phoneDeviceId, receiverDeviceId: desktopDeviceId, role: 'phone-to-desktop',
  epoch, counter: 1_000_001, opId: 'op-fixture', expiresAt: Date.now() + 60_000,
});
const peer = { epoch, lastCounter: 0, revoked: false };
const verifyArgs = {
  pairingSecret: desktopSecret,
  expectedReceiverDeviceId: desktopDeviceId,
  expectedRole: 'phone-to-desktop',
  peer,
  now: Date.now(),
};
const desktopOpened = desktopFrame.verifyFrame({ frame: phoneSealed, ...verifyArgs });
check(desktopOpened.ok && JSON.stringify(desktopOpened.payload).includes('sessions.list'),
  `desktop verifies a phone-sealed frame${desktopOpened.ok ? '' : ` (${desktopOpened.reason}: ${desktopOpened.detail})`}`);
check(!desktopFrame.verifyFrame({ frame: { ...phoneSealed, opId: 'someone-elses-op' }, ...verifyArgs }).ok,
  'desktop rejects a tampered phone frame');

const desktopSealed = desktopFrame.sealFrame({
  payload: { t: 'sessions.list.result', sessions: [{ id: 's1', title: 'hello' }] },
  pairingSecret: desktopSecret,
  senderDeviceId: desktopDeviceId, receiverDeviceId: phoneDeviceId, role: 'desktop-to-phone',
  epoch, counter: 2_000_001, opId: 'op-fixture-2', expiresAt: Date.now() + 60_000,
});
const phoneOpened = phoneFrame.openFrame(desktopSealed, phoneSecret);
check(phoneOpened && phoneOpened.t === 'sessions.list.result', 'phone opens a desktop-sealed frame');
check(phoneFrame.openFrame({ ...desktopSealed, counter: desktopSealed.counter + 1 }, phoneSecret) === null,
  'a tampered header fails authentication');

fs.rmSync(out, { recursive: true, force: true });
for (const [ok, label] of checks) console.log(`${ok ? 'PASS' : 'FAIL'} ${label}`);
const failed = checks.filter(([ok]) => !ok).length;
console.log(failed ? `\n${failed} interop check(s) failed` : `\nall ${checks.length} interop checks passed`);
process.exitCode = failed ? 1 : 0;
