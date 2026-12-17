<div align="center">
  <img src="./public/icon.svg" alt="NullCask Logo" width="88" height="88" />
  <h1>NullCask</h1>
  <p><strong>Zero-knowledge, 100% local-first password manager PWA — no backend, no accounts, zero third-party network requests.</strong></p>

  <p>
    <a href="https://kollie0801.github.io/nullcask/"><strong>Launch Live PWA &rarr;</strong></a>
    &nbsp;&middot;&nbsp;
    <a href="#cryptographic-architecture">Architecture</a>
    &nbsp;&middot;&nbsp;
    <a href="#threat-model--known-limitations">Threat Model</a>
    &nbsp;&middot;&nbsp;
    <a href="#local-development">Local Setup</a>
    &nbsp;&middot;&nbsp;
    <a href="./SECURITY.md">Security Policy</a>
  </p>

  <p>
    <a href="https://github.com/kollie0801/nullcask/actions/workflows/ci.yml">
      <img src="https://github.com/kollie0801/nullcask/actions/workflows/ci.yml/badge.svg" alt="CI" />
    </a>
    <a href="https://github.com/kollie0801/nullcask/actions/workflows/deploy-pages.yml">
      <img src="https://github.com/kollie0801/nullcask/actions/workflows/deploy-pages.yml/badge.svg" alt="Deploy to GitHub Pages" />
    </a>
    <a href="./LICENSE">
      <img src="https://img.shields.io/badge/license-MIT-10B981.svg" alt="MIT License" />
    </a>
    <img src="https://img.shields.io/badge/crypto-AES--256--GCM%20%2B%20Argon2id%2064MiB-0F172A.svg" alt="AES-256-GCM + Argon2id 64 MiB" />
    <img src="https://img.shields.io/badge/network-0%20third--party%20requests-10B981.svg" alt="Zero third-party requests" />
    <img src="https://img.shields.io/badge/PWA-Offline%20Ready-6366F1.svg" alt="Offline Ready PWA" />
  </p>

  <br />
  <a href="https://kollie0801.github.io/nullcask/">
    <img src="./public/og-preview.png" alt="NullCask Zero-Knowledge Local-First Password Manager PWA" width="100%" />
  </a>
</div>

---

## Why NullCask?

Most password managers ask you to trust a cloud server, create an account, or install closed-source software. **NullCask** runs entirely inside your browser as an installable Progressive Web App (PWA) using standard **Web Crypto API (`SubtleCrypto`)** and **IndexedDB**—so your secrets never leave your device unless you explicitly export an encrypted `.npvault` backup.

| Capability | NullCask |
| --- | --- |
| **Account / Cloud Required** | None — works 100% offline from first launch |
| **Third-Party Requests** | **Zero** — no external fonts, CDNs, analytics, or APIs (enforced via strict CSP) |
| **Encryption** | `Argon2id` (64 MiB, 3 iterations, p=1, RFC 9106 v0x13 via WASM Worker) + `AES-256-GCM` with v3 authenticated metadata (AAD) |
| **Biometric Unlock** | Native WebAuthn fingerprint / screen-lock with **WebAuthn PRF** support + transparent fallback |
| **Active Guards** | Idle auto-lock, exponential brute-force lockout, focus-aware clipboard auto-clear |
| **Portable Backups** | Encrypted `.npvault` export, native mobile share sheet, smart merge & confirmed replace import |
| **Languages** | English, 繁體中文 (Traditional Chinese), 日本語 (Japanese) |

---

## Key Features

- **Zero-Knowledge Local Vault**: Credentials are encrypted in-browser with `AES-256-GCM` and stored locally in IndexedDB—never in `localStorage`, cookies, or remote servers.
- **Strict Zero-Network Privacy**: Self-contained assets and system font stacks with a strict Content Security Policy (`default-src 'self'; connect-src 'self'; object-src 'none'`).
- **Biometric Unlock (WebAuthn)**: Unlock with device fingerprint, Face ID, Touch ID, or screen lock. Uses WebAuthn `prf` hardware key derivation where supported, with a documented device-key fallback.
- **Active Session Protection**: Configurable idle auto-lock (including nested scroll containers), optional lock-on-tab-hide, progressive brute-force cooldowns (`30s → 2m → 10m → 30m`) persisted across reloads, and non-extractable runtime `CryptoKey` handling.
- **Focus-Aware Clipboard Guard**: Automatically wipes copied usernames/passwords after a configurable countdown. If the browser blocks clearing while backgrounded, NullCask flags a pending clear and retries automatically on refocus instead of showing a false confirmation.
- **Encrypted Backup & Cross-Device Transfer**: Export portable `.npvault` bundles via file download or the native OS share sheet (e.g., to Google Drive or another device), and import with Smart Merge or confirmed Replace.
- **CSPRNG Password Generator & Syntax-Highlighted Reveal**: Rejection-sampled `crypto.getRandomValues` password generator with Fisher-Yates shuffle, ambiguous-character filtering, and color-coded letters/numbers/symbols on reveal.
- **Installable Mobile & Desktop PWA**: Runs offline like a native app on Android, iOS, macOS, Windows, and Linux.

---

## Cryptographic Architecture

NullCask combines **Argon2id** (`hash-wasm` WebAssembly running inside an isolated Web Worker) for memory-hard key derivation with native browser **Web Crypto API (`SubtleCrypto`)** for `AES-256-GCM` authenticated encryption and `HKDF-SHA256` biometric key wrapping.

```mermaid
flowchart LR
    MP["Master Password"] --> KDF["Argon2id (WASM Web Worker)<br/>64 MiB, 3 iterations, p=1 + 128-bit salt"]
    KDF --> KEY["AES-256-GCM Key<br/>(non-extractable in memory;<br/>raw buffer zeroed & worker terminated)"]
    KEY --> ENC["AES-256-GCM Encrypt<br/>fresh 96-bit IV + v3 AAD header"]
    ENC --> IDB[("Local IndexedDB<br/>Ciphertext Only")]
    ENC -. "Manual Export / Share" .-> FILE[".npvault Encrypted Backup"]

    BIO["WebAuthn Biometrics<br/>(UV + UP verified)"] --> PRF["WebAuthn PRF → HKDF-SHA256<br/>(or IDB device wrapping key)"]
    PRF -. "Unwraps Vault Key" .-> KEY
```

| Layer | Implementation |
| --- | --- |
| **Key Derivation (KDF)** | `Argon2id` (RFC 9106 `v0x13`, **64 MiB** memory, **3 iterations**, **parallelism 1**) via `hash-wasm` inside a short-lived Web Worker that terminates immediately after derivation to release WASM memory. Fresh 128-bit random salt per vault creation or master password change. Validates imported parameters within `19–256 MiB`, `1–10` iterations, `1–4` lanes to prevent downgrade or memory-DoS. |
| **Vault Encryption** | `AES-256-GCM` with a fresh random 96-bit IV on every write. |
| **Authenticated Metadata (v3 AAD)** | Version 3 blobs bind canonical header metadata (`app`, `version`, `kdf`) as AES-GCM **Additional Authenticated Data (AAD)** so tampering with Argon2id parameters or headers fails decryption. |
| **In-Memory Key Handling** | Raw 32-byte Argon2id output is transferred from the Web Worker, immediately imported into a non-extractable `CryptoKey` (`extractable: false`), and explicitly zeroed (`.fill(0)`) in `finally`; locking or resetting clears references and invalidates in-flight async operations. |
| **Local Persistence** | Encrypted vault blobs, settings, lockout counters, and optional biometric wrapping records are stored only in **IndexedDB**. |

---

## Threat Model & Known Limitations

Security tools should be honest about their boundaries.

### Protected Against
- **Server breaches & cloud leaks**: No backend exists; ciphertext only leaves your device if you manually export `.npvault`.
- **Third-party script / network exfiltration**: Zero external asset requests plus a strict CSP.
- **Offline brute-force & metadata tampering**: Memory-hard Argon2id (64 MiB, 3 iterations) resists GPU/ASIC guessing; v3 AAD detects header/KDF tampering.
- **Casual walk-up access**: Idle auto-lock, quick manual lock, persistent failed-attempt cooldowns, and timed clipboard clearing.

### Biometric Unlock: WebAuthn PRF vs. Fallback Device-Key
1. **WebAuthn PRF Mode (Preferred)**: When supported by the browser and platform authenticator, NullCask derives an AES-GCM wrapping key via `HKDF-SHA256` from the authenticator's 32-byte PRF output on each biometric verification. **No wrapping key is stored in IndexedDB.**
2. **Fallback Device-Key Mode**: On browsers/authenticators without WebAuthn PRF, NullCask generates a non-extractable AES-GCM wrapping key in IndexedDB gated behind a verified WebAuthn `UP` + `UV` assertion.
   - **Trade-off**: Protects against casual walk-up access, but an attacker with full local OS/browser profile access or DevTools on an unlocked device could bypass the WebAuthn gate. If you require strict master-password-only unlocking on devices without PRF, keep biometric unlock disabled.

### Browser Clipboard Limitations
Modern browsers restrict `navigator.clipboard.writeText('')` while a tab is unfocused or backgrounded. If the timer expires while you are in another app and the browser blocks clearing, NullCask enters a `pendingClear` state, displays a reminder banner, retries automatically when refocused, and provides a one-tap **Clear Now** button. OS-level clipboard histories operate outside browser control.

### Out of Scope
Compromised operating systems, keyloggers, malicious browser extensions granted access to the NullCask origin, or physical/debugger access to an already-unlocked tab.

---

## Install as an App (PWA)

Open **[https://kollie0801.github.io/nullcask/](https://kollie0801.github.io/nullcask/)**:

- **Android (Chrome)**: Tap the menu (`⋮`) → **Install app** (or **Add to Home screen**) for offline fullscreen launch and native fingerprint unlock.
- **iPhone / iPad (Safari)**: Tap **Share** → **Add to Home Screen**.
- **Desktop (Chrome / Edge / Brave)**: Click the install icon in the address bar.

---

## Local Development

### Prerequisites
- [Node.js](https://nodejs.org/) 22+ and `npm` (used by CI and `package-lock.json`); [Bun](https://bun.sh/) also works as an optional alternative.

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

# Run unit tests (90 tests via Vitest)
npm test

# Build for production (outputs to dist/)
npm run build

# Preview the production build locally
npm run preview
```

---

## Self-Hosting & Deployment

NullCask compiles to a static bundle in `dist/` that runs on any static HTTPS host (GitHub Pages, Cloudflare Pages, Netlify, Vercel, or Nginx/Caddy).

> **Important:** Web Crypto (`crypto.subtle`) and WebAuthn require a **secure context** (`https://` or `http://localhost`). Always serve NullCask over HTTPS in production.

```bash
# Root domain deployment (/)
npm run build

# Subpath deployment (e.g., GitHub Pages at /nullcask/)
VITE_BASE_PATH=/nullcask/ npm run build
```

This repository includes [.github/workflows/deploy-pages.yml](./.github/workflows/deploy-pages.yml) to automatically type-check, test, build, and deploy to GitHub Pages on pushes to `main`.

---

## Tech Stack

- **UI**: React 19, TypeScript (`strict: true`), Tailwind CSS v4, Lucide icons
- **Build & PWA**: Vite 8, `vite-plugin-pwa` (Workbox offline precaching)
- **Testing & CI**: Vitest, GitHub Actions
- **Cryptography & Storage**: `hash-wasm` (Argon2id WASM in Web Worker), Native Web Crypto API (`AES-256-GCM`, `HKDF-SHA256`), WebAuthn, IndexedDB

---

## Contributing & Security

- Contributions, translations, and bug reports are welcome—see [CONTRIBUTING.md](./CONTRIBUTING.md).
- To report a security vulnerability responsibly, please follow [SECURITY.md](./SECURITY.md).

---

## License

NullCask is open-source software licensed under the [MIT License](./LICENSE).

<div align="center">
  <sub>If you find NullCask useful, consider giving the repository a ⭐ on GitHub!</sub>
</div>
