# Security Policy

NullPass is a zero-knowledge, local-first password manager. We take security reports seriously and appreciate responsible disclosure.

## Supported Versions

Only the latest commit on `main` (and the corresponding live deployment) receives security fixes.

## Reporting a Vulnerability

**Please do not report security vulnerabilities in public GitHub Issues or Pull Requests.**

Instead, please report them privately via:

1. **GitHub Private Vulnerability Reporting** (preferred): Open the **Security** tab of this repository and click **Report a vulnerability**.
2. If private vulnerability reporting is not enabled, open an issue with minimal details asking for a private contact channel—never post exploit details, sensitive vaults, or real credentials publicly.

### What to Include

- A clear description of the vulnerability and potential security impact.
- Step-by-step reproduction steps or a minimal proof of concept.
- Affected browser / OS / PWA environment (if applicable).
- Any suggested fix or mitigation (optional).

## Scope & Known Limitations

Before reporting, please review the [Threat Model & Known Limitations](./README.md#threat-model--known-limitations) section in `README.md`, including:

- WebAuthn PRF vs. fallback device-key trade-offs on browsers lacking PRF support.
- Browser focus restrictions on background clipboard clearing (`pendingClear` fallback).
- Compromise of the host OS, browser profile, or malicious browser extensions.

## Disclosure Expectations

- We aim to acknowledge reports within **72 hours**.
- Once a fix is verified and merged, we will credit reporters (if desired) in the release notes / commit history.
