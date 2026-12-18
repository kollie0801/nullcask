import type { Translations } from '../i18n/types';
import { base64ToBytes, bytesToBase64 } from './crypto';

type BiometricReasonKey =
  | 'needHttps'
  | 'unsupportedBrowser'
  | 'noPlatformSensor'
  | 'readyInIframe'
  | 'ready'
  | 'cannotReadStatus';

export interface BiometricSupportStatus {
  supported: boolean;
  inIframe: boolean;
  reasonKey: BiometricReasonKey;
}

export interface BiometricRegistrationResult {
  credentialId: string;
  prfOutput?: Uint8Array;
  prfSaltBase64?: string;
}

export interface BiometricVerificationResult {
  verified: boolean;
  prfOutput?: Uint8Array;
}

interface PrfEvalValues {
  first: BufferSource;
  second?: BufferSource;
}

interface PrfExtensionInput {
  eval?: PrfEvalValues;
}

function buildPrfExtensions(prfSalt: Uint8Array<ArrayBuffer>): AuthenticationExtensionsClientInputs {
  const input: { prf: PrfExtensionInput } = {
    prf: {
      eval: {
        first: prfSalt,
      },
    },
  };
  return input as unknown as AuthenticationExtensionsClientInputs;
}

interface PrfExtensionOutput {
  enabled?: boolean;
  results?: { first?: BufferSource };
}

function extractPrfExtensionOutput(
  results: AuthenticationExtensionsClientOutputs | undefined
): { enabled: boolean; first?: Uint8Array } {
  const prf = (results as unknown as { prf?: PrfExtensionOutput } | undefined)?.prf;
  if (!prf) return { enabled: false };

  const rawFirst = prf.results?.first;
  let first: Uint8Array | undefined;
  if (rawFirst instanceof ArrayBuffer) {
    const bytes = new Uint8Array(rawFirst.slice(0));
    if (bytes.byteLength >= 32) first = bytes;
  } else if (rawFirst && ArrayBuffer.isView(rawFirst)) {
    const bytes = new Uint8Array(rawFirst.buffer, rawFirst.byteOffset, rawFirst.byteLength).slice();
    if (bytes.byteLength >= 32) first = bytes;
  }

  return { enabled: Boolean(prf.enabled), first };
}

function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes)
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function bufferToBase64Url(buffer: ArrayBuffer): string {
  return bytesToBase64Url(new Uint8Array(buffer));
}

function base64UrlToBytes(base64url: string): Uint8Array<ArrayBuffer> {
  const padded = base64url
    .replace(/-/g, '+')
    .replace(/_/g, '/')
    .padEnd(Math.ceil(base64url.length / 4) * 4, '=');
  return base64ToBytes(padded);
}

export async function checkBiometricSupport(): Promise<BiometricSupportStatus> {
  if (typeof window === 'undefined' || !window.isSecureContext) {
    return { supported: false, inIframe: false, reasonKey: 'needHttps' };
  }

  let inIframe = false;
  try {
    inIframe = window.self !== window.top;
  } catch {
    inIframe = true;
  }

  if (!window.PublicKeyCredential || !navigator.credentials) {
    return { supported: false, inIframe, reasonKey: 'unsupportedBrowser' };
  }

  try {
    const available = await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
    if (!available) {
      return { supported: false, inIframe, reasonKey: 'noPlatformSensor' };
    }

    return {
      supported: true,
      inIframe,
      reasonKey: inIframe ? 'readyInIframe' : 'ready',
    };
  } catch {
    return { supported: false, inIframe, reasonKey: 'cannotReadStatus' };
  }
}

export async function registerPlatformBiometric(
  messages: Translations['webauthn']
): Promise<BiometricRegistrationResult> {
  const challenge = new Uint8Array(32);
  const userId = new Uint8Array(16);
  const prfSalt = new Uint8Array(32);
  crypto.getRandomValues(challenge);
  crypto.getRandomValues(userId);
  crypto.getRandomValues(prfSalt);

  const extensions = buildPrfExtensions(prfSalt);

  try {
    const credential = (await navigator.credentials.create({
      publicKey: {
        challenge,
        rp: {
          name: 'NullCask',
          id: window.location.hostname,
        },
        user: {
          id: userId,
          name: 'vault-owner@local',
          displayName: 'NullCask Owner',
        },
        pubKeyCredParams: [
          { type: 'public-key', alg: -7 },
          { type: 'public-key', alg: -257 },
        ],
        authenticatorSelection: {
          authenticatorAttachment: 'platform',
          userVerification: 'required',
          residentKey: 'preferred',
        },
        extensions,
        timeout: 60_000,
        attestation: 'none',
      },
    })) as PublicKeyCredential | null;

    if (!credential) {
      throw new Error(messages.registrationIncomplete);
    }

    const credentialId = bufferToBase64Url(credential.rawId);
    const prfResult = extractPrfExtensionOutput(credential.getClientExtensionResults?.());
    const prfSaltBase64 = bytesToBase64(prfSalt);

    if (prfResult.first) {
      return {
        credentialId,
        prfOutput: prfResult.first,
        prfSaltBase64,
      };
    }

    // WebAuthn Level 3: CTAP 2.1 / platform authenticators without hmac-secret-mc
    // report `prf.enabled: true` on create() and only emit `prf.results.first` on get().
    if (prfResult.enabled) {
      try {
        const verification = await verifyPlatformBiometric(credentialId, messages, prfSaltBase64);
        if (verification.verified && verification.prfOutput) {
          return {
            credentialId,
            prfOutput: verification.prfOutput,
            prfSaltBase64,
          };
        }
      } catch {
        // Graceful fallback (e.g. Safari expired user activation or dismissed 2nd prompt)
      }
    }

    return { credentialId };
  } catch (err) {
    throw new Error(mapWebAuthnError(err, messages));
  }
}

export async function verifyPlatformBiometric(
  credentialIdBase64Url: string,
  messages: Translations['webauthn'],
  prfSaltBase64?: string
): Promise<BiometricVerificationResult> {
  const challenge = new Uint8Array(32);
  crypto.getRandomValues(challenge);
  const expectedChallenge = bytesToBase64Url(challenge);
  const credBytes = base64UrlToBytes(credentialIdBase64Url);

  const publicKey: PublicKeyCredentialRequestOptions = {
    challenge,
    rpId: window.location.hostname,
    allowCredentials: [
      {
        type: 'public-key',
        id: credBytes,
        transports: ['internal'],
      },
    ],
    userVerification: 'required',
    timeout: 60_000,
  };

  if (prfSaltBase64) {
    publicKey.extensions = buildPrfExtensions(base64ToBytes(prfSaltBase64));
  }

  let assertion: PublicKeyCredential | null;
  try {
    assertion = (await navigator.credentials.get({
      publicKey,
    })) as PublicKeyCredential | null;
  } catch (err) {
    throw new Error(mapWebAuthnError(err, messages));
  }

  if (!assertion || !assertion.id) {
    return { verified: false };
  }

  const response = assertion.response as AuthenticatorAssertionResponse;
  if (!response?.clientDataJSON || !response?.authenticatorData) {
    return { verified: false };
  }

  let clientData: { type?: unknown; challenge?: unknown; origin?: unknown };
  try {
    const clientDataJson = new TextDecoder().decode(response.clientDataJSON);
    clientData = JSON.parse(clientDataJson) as {
      type?: unknown;
      challenge?: unknown;
      origin?: unknown;
    };
  } catch {
    return { verified: false };
  }

  if (
    clientData.type !== 'webauthn.get' ||
    clientData.challenge !== expectedChallenge ||
    clientData.origin !== window.location.origin
  ) {
    return { verified: false };
  }

  // WebAuthn authenticatorData: 32-byte rpIdHash + 1-byte flags + 4-byte signCount (>= 37 bytes)
  const authData = new Uint8Array(response.authenticatorData);
  if (authData.byteLength < 37) {
    return { verified: false };
  }

  const flags = authData[32];
  const userPresent = (flags & 0x01) !== 0;
  const userVerified = (flags & 0x04) !== 0;
  if (!userPresent || !userVerified) {
    return { verified: false };
  }

  const { first: prfOutput } = extractPrfExtensionOutput(assertion.getClientExtensionResults?.());

  return { verified: true, prfOutput };
}

function mapWebAuthnError(err: unknown, messages: Translations['webauthn']): string {
  if (err instanceof DOMException) {
    if (err.name === 'NotAllowedError') return messages.errNotAllowed;
    if (err.name === 'SecurityError') return messages.errSecurity;
    if (err.name === 'InvalidStateError') return messages.errInvalidState;
  }
  return err instanceof Error ? err.message : messages.errGeneric;
}
