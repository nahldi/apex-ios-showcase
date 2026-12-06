# Apex for iOS

A native phone client for the Apex desktop agent workspace, built with Expo,
React Native, and TypeScript.

This is a source-only portfolio snapshot. It includes no hosted service,
production credentials, original commit history, or previously built app files.
The desktop companion is [Apex](https://github.com/nahldi/apex-showcase).

## What is implemented

- Email/password sign-in through a Supabase project you deploy.
- A list of desktop sessions, a streaming chat view, message sending, and stop.
- An authenticated relay-ticket exchange followed by a WebSocket connection.
- Device pairing using P-256 keys, signed device proofs, and a derived channel
  secret. Application frames use HKDF-SHA256 and AES-256-GCM.
- A protocol interoperability script that exercises the phone crypto against
  the desktop modules, including tamper and authority-mismatch cases.
- A manual GitHub Actions workflow for an unsigned iOS archive.

The app is a developing companion client, not a complete replacement for every
desktop feature. Live account access, relay deployment, and installation on a
phone require your own setup.

## Run from source

Requires Node.js 22 or later. Native iOS compilation additionally requires macOS
and Xcode; the included workflow can perform that compilation on a macOS runner.

```bash
git clone https://github.com/nahldi/apex-ios-showcase.git
cd apex-ios-showcase
npm ci
cp .env.example .env
```

Set these three values in your local `.env` file:

| Variable | Value |
|---|---|
| `EXPO_PUBLIC_SUPABASE_URL` | The HTTPS origin of your Supabase project |
| `EXPO_PUBLIC_SUPABASE_ANON_KEY` | Your project's public publishable or anon key |
| `EXPO_PUBLIC_RELAY_URL` | The WSS origin of your deployed Apex relay |

Use origins without paths, query parameters, or embedded credentials. These
settings are included in the app bundle and are public client configuration.
Never enter a Supabase service-role key, a provider API secret, or a user's
access token. Local `.env` files are ignored by Git.

The relay, Supabase project, and desktop must belong to the same deployment.
Deploy and authorize your account following the desktop repository's
[`mobile-portal/DEPLOY.md`](https://github.com/nahldi/apex-showcase/blob/main/mobile-portal/DEPLOY.md).
This repository does not connect to the original author's backend.

```bash
npm run start
npm run typecheck
```

Expo reads the `EXPO_PUBLIC_` settings when bundling the app. Restart or rebuild
after changing them. Without valid configuration the app shows setup guidance;
it does not create an authentication client or open a relay connection.
See the [Expo environment-variable documentation](https://docs.expo.dev/guides/environment-variables/).

## Protocol checks

Place the desktop checkout alongside this repository or pass its path:

```bash
npm run interop -- ../apex-showcase
```

The script bundles the real phone and desktop modules. It checks the pairing
code, channel-secret agreement, device proof, bidirectional sealed frames, and
rejection of tampering. It runs locally and does not require production accounts.
A successful local check does not replace testing against your deployed relay.

## Build an unsigned iOS app

In GitHub, set repository Actions variables with the three `EXPO_PUBLIC_` names
above if you want a configured build. They are public client settings, not server
secrets. Then run **Actions → iOS build → Run workflow**. Builds run only when
manually requested. The workflow uploads an unsigned `.ipa`; signing and device
installation require your own Apple setup. Signing files and generated builds
are excluded from the source snapshot.

## Source map

| Path | Responsibility |
|---|---|
| `App.tsx` | Auth state, pairing lifecycle, sessions and streaming events |
| `src/screens/` | Login, session list, and chat UI |
| `src/lib/config.ts` | Public environment configuration and validation |
| `src/lib/auth.ts` | Supabase authentication |
| `src/lib/relay.ts` | Ticket exchange and WebSocket transport |
| `src/lib/pairing.ts` | Device keys, pairing proof, and channel-secret derivation |
| `src/lib/secureFrame.ts` | Sealing and opening application frames |
| `scripts/interop-check.mjs` | Local desktop/phone protocol checks |
