# NullPass

[![CI](https://github.com/kollie0801/nullpass/actions/workflows/ci.yml/badge.svg)](https://github.com/kollie0801/nullpass/actions/workflows/ci.yml)
[![Deploy to GitHub Pages](https://github.com/kollie0801/nullpass/actions/workflows/deploy-pages.yml/badge.svg)](https://github.com/kollie0801/nullpass/actions/workflows/deploy-pages.yml)

**Live PWA:** https://kollie0801.github.io/nullpass/

**NullPass** is a zero-knowledge, local-first Progressive Web App (PWA) password manager built with the Web Crypto API and IndexedDB. Your vault is encrypted and decrypted exclusively on your device—NullPass has no backend, no accounts, no analytics, and makes **zero third-party network requests**.

---

## Key Features

- **Zero-Knowledge Local Storage**: All credentials are encrypted locally with AES-256-GCM before ever touching IndexedDB.
- **Zero Third-Party Requests**: No external font CDNs, trackers, telemetry, or remote API calls; enforced with a strict Content Security Policy (CSP).
- **Biometric Unlock (WebAuthn)**: Fast platform unlock (fingerprint / Face ID / Touch ID / Windows Hello) with WebAuthn PRF support where available and a transparent device-key fallback.
- **Idle Auto-Lock & Lockout Backoff**: Configurable idle auto-lock (including scroll activity inside nested panes) and exponential lockout backoff on repeated failed master password attempts.
- **Clipboard Auto-Clear Guard**: Automatically wipes copied secrets after a configurable countdown and detects when a backgrounded browser tab defers clipboard clearing, offering automatic retry on refocus or one-click clearing.
- **Encrypted Backup & Restore**: Export and import encrypted JSON vault backups with size validation, schema checks, merge mode, and explicit two-step confirmation for full vault replacement.
- **Built-in Password Generator & Strength Meter**: Cryptographically secure (`crypto.getRandomValues`) password generation and strength analysis that penalizes common dictionary patterns, sequences, and repetitions.
- **Offline-Ready PWA & Multi-Language UI**: Installable on mobile and desktop with offline caching and full support for **English**, **繁體中文 (Traditional Chinese)**, and **日本語 (Japanese)**.

---

## Cryptographic Architecture

NullPass uses standard browser **Web Crypto API (`SubtleCrypto`)** primitives with no custom cryptography:

| Layer | Implementation |
| --- | --- |
| **Key Derivation (KDF)** | `PBKDF2-HMAC-SHA256` with **600,000 iterations** (OWASP recommendation) and a fresh 128-bit random salt per vault creation or master password change. Backwards-compatible with existing vaults using `>= 100,000` iterations (and validated up to `2,000,000`). |
| **Vault Encryption** | `AES-256-GCM` with a fresh random 96-bit IV on every vault write. |
| **Authenticated Metadata (v2 AAD)** | Version 2 vault blobs bind canonical header metadata (`app`, `version`, `kdf`) as AES-GCM **Additional Authenticated Data (AAD)** so tampering with KDF parameters or blob headers causes decryption to fail. Version 1 blobs (without AAD) remain readable for seamless backwards compatibility. |
| **In-Memory Key Handling** | The active vault `CryptoKey` is derived with `extractable: false` and kept only in memory while unlocked; locking or resetting clears session references and invalidates in-flight async operations. |
| **Local Persistence** | Encrypted vault blobs, settings, lockout metadata, and optional biometric wrapping records are stored locally in **IndexedDB**—never in `localStorage` or cookies. |

---

## Threat Model & Known Limitations

NullPass is designed to be transparent about what it protects against and where browser-based security boundaries lie.

### What NullPass Protects Against

- **Server breaches & cloud leaks**: There is no server and no network sync; your ciphertext never leaves your device unless you manually export an encrypted backup file.
- **Third-party script/network exfiltration**: Zero external asset requests (no Google Fonts or CDNs) combined with a strict CSP (`default-src 'self'`, `connect-src 'self'`, `object-src 'none'`, `base-uri 'none'`).
- **Offline brute-force & metadata tampering**: 600,000-iteration PBKDF2-HMAC-SHA256 slows password guessing, and v2 AAD detects tampering with stored vault metadata.
- **Casual walk-up access**: Configurable idle auto-lock, quick manual lock, failed-attempt backoff, and timed clipboard clearing reduce exposure from unattended sessions.

### Biometric Unlock: WebAuthn PRF vs. Fallback Device-Key

NullPass supports two biometric unlock modes depending on browser and platform authenticator capabilities:

1. **WebAuthn PRF Mode (Preferred)**: When the browser and authenticator support the WebAuthn `prf` extension, NullPass derives an AES-GCM wrapping key via `HKDF-SHA256` from the authenticator's 32-byte PRF output on each biometric verification. **No wrapping key is persisted in IndexedDB**—only the wrapped vault key and PRF salt are stored.
2. **Fallback Device-Key Mode**: On browsers or authenticators that do not yet expose WebAuthn PRF, NullPass generates a non-extractable AES-GCM device wrapping key stored in IndexedDB and gates its use behind a verified WebAuthn user-verification (`UP` + `UV`) assertion.
   - **Trade-off**: Fallback mode provides convenient protection against casual device access, but because the wrapping key lives in the browser's IndexedDB profile, an attacker with full local OS/browser profile compromise or DevTools access while the device is unlocked could potentially bypass the WebAuthn check. If your threat model requires strict master-password-only unlocking on devices without WebAuthn PRF, keep biometric unlock disabled.

### Browser Clipboard Focus Limitations

Modern browsers restrict programmatic `navigator.clipboard.writeText('')` calls when the page is unfocused or backgrounded (e.g., after you switch to another app to paste a password):

- If the countdown expires while NullPass is backgrounded and the browser blocks the clear call, NullPass **does not** report a false "Clipboard cleared" confirmation.
- Instead, it enters a `pendingClear` state, displays a clear reminder banner, automatically retries clearing the clipboard as soon as the NullPass tab regains focus/visibility, and provides a one-tap **Clear Now** action.
- Note: OS-level clipboard history managers (such as Windows Clipboard History, macOS clipboard managers, or Android keyboard clipboards) operate outside browser control and may retain copied values until cleared in the OS.

### Out of Scope

NullPass cannot protect credentials against:

- Compromised operating systems, keyloggers, or malware on your device.
- Malicious browser extensions with access to the NullPass origin.
- Physical or debugger access to an already-unlocked browser tab.

---

## Local Development

### Prerequisites

- [Node.js](https://nodejs.org/) 22+ and `npm` (used by CI and `package-lock.json`); [Bun](https://bun.sh/) is also supported as an optional alternative.

### Commands

```bash
# Install dependencies
npm install

# Start the local development server (http://localhost:3000)
npm run dev

# Opt-in to Service Worker / PWA testing during local development
VITE_PWA_DEV=true npm run dev

# Type-check with strict TypeScript
npm run lint

# Run unit tests (Vitest)
npm test

# Build for production (outputs to dist/)
npm run build

# Preview the production build locally
npm run preview
```

---

## Deployment

NullPass compiles to a static bundle in `dist/` and can be hosted on any static host (GitHub Pages, Cloudflare Pages, Netlify, Vercel, or a self-hosted web server).

> **Important:** Web Crypto (`crypto.subtle`) and WebAuthn require a **secure context** (`https://` or `http://localhost`). Always serve NullPass over HTTPS in production.

### Root Domain Deployment

```bash
npm run build
```

Deploy the contents of `dist/` to your domain root (`/`).

### Subpath Deployment (e.g., GitHub Pages)

Set `VITE_BASE_PATH` at build time so asset URLs and the PWA manifest (`id`, `start_url`, `scope`, and icon paths) all resolve under your repository subpath:

```bash
VITE_BASE_PATH=/nullpass/ npm run build
```

Deploy the generated `dist/` directory to `https://<username>.github.io/nullpass/`.

---

## License

NullPass is open-source software licensed under the [MIT License](./LICENSE).
