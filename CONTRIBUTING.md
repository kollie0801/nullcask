# Contributing to NullCask

Thank you for your interest in contributing to NullCask!

## Guiding Principles

NullCask is a security-critical, local-first PWA. Every contribution should preserve:

1. **Zero third-party network requests** — never add external CDNs, font links, analytics, telemetry, or remote API calls.
2. **Strict CSP compatibility** — no inline scripts or `eval`.
3. **Vetted cryptography only** — use standard Web Crypto (`AES-256-GCM`, `HKDF-SHA256`) and `hash-wasm` (`Argon2id`); do not introduce custom cryptographic primitives.
4. **Strict TypeScript & clean tests** — keep `strict: true`, zero warnings, and unit test coverage for crypto/storage/format logic.

## Development Setup

```bash
git clone https://github.com/kollie0801/nullcask.git
cd nullcask
npm install
npm run dev
```

Before opening a Pull Request, make sure all checks pass:

```bash
npm run lint   # TypeScript strict type-check (tsc --noEmit)
npm test       # Unit tests (Vitest)
npm run build  # Production bundle & PWA generation
```

## Ways to Contribute

- **Bug fixes & security hardening**: Include regression tests under `src/lib/__tests__/` whenever touching crypto, parsing, validation, or formatting logic.
- **Translations (i18n)**: Add or refine locales in `src/i18n/locales/` following the `Translations` interface in `src/i18n/types.ts`.
- **Accessibility & mobile PWA polish**: Improvements to keyboard navigation, screen-reader semantics, touch targets, and mobile browser quirks are always welcome.

## Security Issues

Never open a public issue or PR for an unpatched security vulnerability. See [SECURITY.md](./SECURITY.md).
