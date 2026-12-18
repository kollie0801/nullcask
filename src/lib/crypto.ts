import {
  ALL_CATEGORIES,
  type Argon2idKdfConfig,
  type CredentialCategory,
  type EncryptedVaultBlob,
  type VaultCredential,
  type VaultPayload,
} from '../types/vault';
import type { Argon2idWorkerRequest, Argon2idWorkerResponse } from './kdf.worker';

const VALID_CATEGORIES = new Set<string>(ALL_CATEGORIES);

function sanitizeCredential(raw: unknown, fallbackNow: number): VaultCredential | null {
  if (!raw || typeof raw !== 'object') return null;
  const item = raw as Record<string, unknown>;
  const category: CredentialCategory =
    typeof item.category === 'string' && VALID_CATEGORIES.has(item.category)
      ? (item.category as CredentialCategory)
      : 'other';

  const createdAt =
    typeof item.createdAt === 'number' && Number.isFinite(item.createdAt)
      ? item.createdAt
      : fallbackNow;
  const updatedAt =
    typeof item.updatedAt === 'number' && Number.isFinite(item.updatedAt)
      ? item.updatedAt
      : createdAt;

  return {
    id: typeof item.id === 'string' && item.id.trim() ? item.id : crypto.randomUUID(),
    title: typeof item.title === 'string' ? item.title : '',
    username: typeof item.username === 'string' ? item.username : '',
    password: typeof item.password === 'string' ? item.password : '',
    url: typeof item.url === 'string' ? item.url : '',
    category,
    notes: typeof item.notes === 'string' ? item.notes : '',
    favorite: Boolean(item.favorite),
    createdAt,
    updatedAt,
  };
}

export const VAULT_FORMAT_VERSION = 3 as const;
export const ARGON2ID_VERSION = 19 as const; // RFC 9106 v0x13
export const ARGON2ID_MEMORY_KIB = 65_536; // 64 MiB
export const ARGON2ID_ITERATIONS = 3;
export const ARGON2ID_PARALLELISM = 1;
export const ARGON2ID_HASH_LENGTH = 32; // 256-bit AES-GCM key

const MIN_ARGON2ID_MEMORY_KIB = 19_456; // 19 MiB (OWASP minimum tier)
const MAX_ARGON2ID_MEMORY_KIB = 262_144; // 256 MiB DoS cap
const MIN_ARGON2ID_ITERATIONS = 1;
const MAX_ARGON2ID_ITERATIONS = 10;
const MIN_ARGON2ID_PARALLELISM = 1;
const MAX_ARGON2ID_PARALLELISM = 4;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const MIN_GCM_CIPHERTEXT_BYTES = 16; // 128-bit GCM auth tag minimum
const BASE64_CHUNK_SIZE = 0x8000;
const BASE64_PATTERN = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const PRF_HKDF_INFO = new TextEncoder().encode('nullcask:webauthn-prf:vault-wrap:v1');

export interface Argon2idParams {
  memoryKiB: number;
  iterations: number;
  parallelism: number;
}

export const DEFAULT_ARGON2ID_PARAMS: Readonly<Argon2idParams> = {
  memoryKiB: ARGON2ID_MEMORY_KIB,
  iterations: ARGON2ID_ITERATIONS,
  parallelism: ARGON2ID_PARALLELISM,
};

/**
 * Copies bytes into a fresh ArrayBuffer-backed Uint8Array so Web Crypto APIs
 * never suffer from subarray byteOffset/byteLength mismatches.
 */
function toBufferSource(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy;
}

export function bytesToBase64(bytes: Uint8Array): string {
  const chunks: string[] = [];
  for (let i = 0; i < bytes.length; i += BASE64_CHUNK_SIZE) {
    chunks.push(String.fromCharCode(...bytes.subarray(i, i + BASE64_CHUNK_SIZE)));
  }
  return btoa(chunks.join(''));
}

export function base64ToBytes(base64: string): Uint8Array<ArrayBuffer> {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function decodedBase64ByteLength(value: unknown): number {
  if (typeof value !== 'string' || value.length === 0 || value.length % 4 !== 0) {
    return -1;
  }
  if (!BASE64_PATTERN.test(value)) {
    return -1;
  }
  const padding = value.endsWith('==') ? 2 : value.endsWith('=') ? 1 : 0;
  return (value.length / 4) * 3 - padding;
}

export function generateSaltBase64(): string {
  const salt = new Uint8Array(SALT_BYTES);
  crypto.getRandomValues(salt);
  return bytesToBase64(salt);
}

export function createArgon2idKdfConfig(
  saltBase64: string = generateSaltBase64(),
  params: Argon2idParams = DEFAULT_ARGON2ID_PARAMS
): Argon2idKdfConfig {
  return {
    algorithm: 'Argon2id',
    version: ARGON2ID_VERSION,
    memoryKiB: params.memoryKiB,
    iterations: params.iterations,
    parallelism: params.parallelism,
    salt: saltBase64,
  };
}

function isValidArgon2idParams(kdf: Partial<Argon2idKdfConfig> | undefined): kdf is Argon2idKdfConfig {
  if (!kdf || typeof kdf !== 'object') return false;
  if (
    kdf.algorithm !== 'Argon2id' ||
    kdf.version !== ARGON2ID_VERSION ||
    typeof kdf.memoryKiB !== 'number' ||
    !Number.isInteger(kdf.memoryKiB) ||
    kdf.memoryKiB < MIN_ARGON2ID_MEMORY_KIB ||
    kdf.memoryKiB > MAX_ARGON2ID_MEMORY_KIB ||
    typeof kdf.iterations !== 'number' ||
    !Number.isInteger(kdf.iterations) ||
    kdf.iterations < MIN_ARGON2ID_ITERATIONS ||
    kdf.iterations > MAX_ARGON2ID_ITERATIONS ||
    typeof kdf.parallelism !== 'number' ||
    !Number.isInteger(kdf.parallelism) ||
    kdf.parallelism < MIN_ARGON2ID_PARALLELISM ||
    kdf.parallelism > MAX_ARGON2ID_PARALLELISM ||
    decodedBase64ByteLength(kdf.salt) < SALT_BYTES
  ) {
    return false;
  }
  return true;
}

function buildVaultAAD(
  blob: Pick<EncryptedVaultBlob, 'app' | 'version' | 'kdf'>
): Uint8Array<ArrayBuffer> {
  const canonical = JSON.stringify({
    app: blob.app,
    version: blob.version,
    kdf: {
      algorithm: blob.kdf.algorithm,
      version: blob.kdf.version,
      memoryKiB: blob.kdf.memoryKiB,
      iterations: blob.kdf.iterations,
      parallelism: blob.kdf.parallelism,
      salt: blob.kdf.salt,
    },
  });
  return new TextEncoder().encode(canonical);
}

let workerRequestSeq = 0;

async function deriveArgon2idRawKeyInWorker(
  passwordBytes: Uint8Array<ArrayBuffer>,
  saltBytes: Uint8Array<ArrayBuffer>,
  params: Argon2idParams
): Promise<Uint8Array<ArrayBuffer>> {
  let worker: Worker;
  try {
    worker = new Worker(new URL('./kdf.worker.ts', import.meta.url), { type: 'module' });
  } catch (err) {
    passwordBytes.fill(0);
    saltBytes.fill(0);
    throw err;
  }
  const id = ++workerRequestSeq;

  return new Promise<Uint8Array<ArrayBuffer>>((resolve, reject) => {
    const cleanup = () => {
      worker.onmessage = null;
      worker.onerror = null;
      worker.onmessageerror = null;
      worker.terminate();
    };

    worker.onmessage = (event: MessageEvent<Argon2idWorkerResponse>) => {
      if (event.data.id !== id) return;
      cleanup();
      if (event.data.error || !event.data.keyBuffer) {
        reject(new Error(event.data.error ?? 'Argon2id key derivation failed'));
        return;
      }
      resolve(new Uint8Array(event.data.keyBuffer));
    };

    worker.onerror = (err) => {
      cleanup();
      reject(new Error(err.message || 'Argon2id worker crashed'));
    };

    worker.onmessageerror = () => {
      cleanup();
      reject(new Error('Argon2id worker message deserialization failed'));
    };

    const request: Argon2idWorkerRequest = {
      id,
      passwordBytes,
      saltBytes,
      memoryKiB: params.memoryKiB,
      iterations: params.iterations,
      parallelism: params.parallelism,
      hashLength: ARGON2ID_HASH_LENGTH,
    };

    try {
      worker.postMessage(request, [passwordBytes.buffer, saltBytes.buffer]);
    } catch (err) {
      cleanup();
      if (passwordBytes.byteLength > 0) passwordBytes.fill(0);
      if (saltBytes.byteLength > 0) saltBytes.fill(0);
      reject(err instanceof Error ? err : new Error('Failed to post message to Argon2id worker'));
    }
  });
}

async function deriveArgon2idRawKey(
  masterPassword: string,
  saltBase64: string,
  params: Argon2idParams
): Promise<Uint8Array<ArrayBuffer>> {
  const passwordBytes = new TextEncoder().encode(masterPassword);
  const saltBytes = base64ToBytes(saltBase64);

  if (typeof Worker !== 'undefined') {
    return deriveArgon2idRawKeyInWorker(passwordBytes, saltBytes, params);
  }

  if (import.meta.env.MODE === 'test') {
    try {
      const { argon2id } = await import('hash-wasm');
      const derived = await argon2id({
        password: passwordBytes,
        salt: saltBytes,
        memorySize: params.memoryKiB,
        iterations: params.iterations,
        parallelism: params.parallelism,
        hashLength: ARGON2ID_HASH_LENGTH,
        outputType: 'binary',
      });
      const copy = toBufferSource(derived);
      derived.fill(0);
      return copy;
    } finally {
      passwordBytes.fill(0);
      saltBytes.fill(0);
    }
  }

  passwordBytes.fill(0);
  saltBytes.fill(0);
  throw new Error('Web Workers are required for Argon2id key derivation');
}

export async function deriveVaultKey(
  masterPassword: string,
  kdfOrSalt: Argon2idKdfConfig | string,
  params: Argon2idParams = DEFAULT_ARGON2ID_PARAMS,
  extractable: boolean = false
): Promise<CryptoKey> {
  const kdf =
    typeof kdfOrSalt === 'string'
      ? createArgon2idKdfConfig(kdfOrSalt, params)
      : kdfOrSalt;

  if (!isValidArgon2idParams(kdf)) {
    throw new RangeError('Invalid Argon2id KDF parameters');
  }

  const rawKeyBytes = await deriveArgon2idRawKey(masterPassword, kdf.salt, {
    memoryKiB: kdf.memoryKiB,
    iterations: kdf.iterations,
    parallelism: kdf.parallelism,
  });

  try {
    return await crypto.subtle.importKey(
      'raw',
      rawKeyBytes,
      { name: 'AES-GCM', length: 256 },
      extractable,
      ['encrypt', 'decrypt']
    );
  } finally {
    rawKeyBytes.fill(0);
  }
}

export async function deriveVaultKeyPair(
  masterPassword: string,
  kdfOrSalt: Argon2idKdfConfig | string,
  params: Argon2idParams = DEFAULT_ARGON2ID_PARAMS
): Promise<{ key: CryptoKey; extractableKey: CryptoKey }> {
  const kdf =
    typeof kdfOrSalt === 'string'
      ? createArgon2idKdfConfig(kdfOrSalt, params)
      : kdfOrSalt;

  if (!isValidArgon2idParams(kdf)) {
    throw new RangeError('Invalid Argon2id KDF parameters');
  }

  const rawKeyBytes = await deriveArgon2idRawKey(masterPassword, kdf.salt, {
    memoryKiB: kdf.memoryKiB,
    iterations: kdf.iterations,
    parallelism: kdf.parallelism,
  });

  try {
    const [key, extractableKey] = await Promise.all([
      crypto.subtle.importKey(
        'raw',
        rawKeyBytes,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
      ),
      crypto.subtle.importKey(
        'raw',
        rawKeyBytes,
        { name: 'AES-GCM', length: 256 },
        true,
        ['encrypt', 'decrypt']
      ),
    ]);
    return { key, extractableKey };
  } finally {
    rawKeyBytes.fill(0);
  }
}

export async function encryptVaultPayload(
  payload: VaultPayload,
  vaultKey: CryptoKey,
  kdf: Argon2idKdfConfig
): Promise<EncryptedVaultBlob> {
  if (!isValidArgon2idParams(kdf)) {
    throw new RangeError('Invalid Argon2id KDF parameters');
  }

  const iv = new Uint8Array(IV_BYTES);
  crypto.getRandomValues(iv);

  const normalizedKdf: Argon2idKdfConfig = {
    algorithm: 'Argon2id',
    version: ARGON2ID_VERSION,
    memoryKiB: kdf.memoryKiB,
    iterations: kdf.iterations,
    parallelism: kdf.parallelism,
    salt: kdf.salt,
  };

  const additionalData = buildVaultAAD({
    app: 'nullcask',
    version: VAULT_FORMAT_VERSION,
    kdf: normalizedKdf,
  });

  const plaintextBytes = new TextEncoder().encode(JSON.stringify(payload));
  let encryptedBuffer: ArrayBuffer;
  try {
    encryptedBuffer = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData },
      vaultKey,
      plaintextBytes
    );
  } finally {
    plaintextBytes.fill(0);
  }

  return {
    app: 'nullcask',
    version: VAULT_FORMAT_VERSION,
    kdf: normalizedKdf,
    cipher: {
      algorithm: 'AES-GCM',
      iv: bytesToBase64(iv),
    },
    ciphertext: bytesToBase64(new Uint8Array(encryptedBuffer)),
    updatedAt: payload.updatedAt,
    itemCount: payload.credentials.length,
  };
}

export async function decryptVaultPayload(
  blob: EncryptedVaultBlob,
  vaultKey: CryptoKey
): Promise<VaultPayload> {
  if (!isValidEncryptedVaultBlob(blob)) {
    throw new Error('Invalid vault blob format');
  }

  const iv = base64ToBytes(blob.cipher.iv);
  const ciphertext = base64ToBytes(blob.ciphertext);

  const decryptedBuffer = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: buildVaultAAD(blob) },
    vaultKey,
    ciphertext
  );

  let json: string;
  try {
    json = new TextDecoder().decode(decryptedBuffer);
  } finally {
    new Uint8Array(decryptedBuffer).fill(0);
  }
  const parsed = JSON.parse(json) as Partial<VaultPayload>;
  if (!parsed || !Array.isArray(parsed.credentials)) {
    throw new Error('Invalid vault payload format');
  }
  const now = Date.now();
  const credentials = parsed.credentials
    .map((entry) => sanitizeCredential(entry, now))
    .filter((entry): entry is VaultCredential => entry !== null);

  return {
    credentials,
    updatedAt:
      typeof parsed.updatedAt === 'number' && Number.isFinite(parsed.updatedAt)
        ? parsed.updatedAt
        : now,
  };
}

export async function decryptBlobWithPassword(
  blob: EncryptedVaultBlob,
  password: string,
  extractable: boolean = false
): Promise<{ payload: VaultPayload; key: CryptoKey }> {
  if (!isValidEncryptedVaultBlob(blob)) {
    throw new Error('Invalid vault blob format');
  }
  const key = await deriveVaultKey(password, blob.kdf, undefined, extractable);
  const payload = await decryptVaultPayload(blob, key);
  return { payload, key };
}

export function isValidEncryptedVaultBlob(value: unknown): value is EncryptedVaultBlob {
  if (!value || typeof value !== 'object') return false;
  const v = value as Partial<EncryptedVaultBlob>;
  return (
    v.app === 'nullcask' &&
    v.version === VAULT_FORMAT_VERSION &&
    isValidArgon2idParams(v.kdf) &&
    v.cipher?.algorithm === 'AES-GCM' &&
    decodedBase64ByteLength(v.cipher?.iv) === IV_BYTES &&
    decodedBase64ByteLength(v.ciphertext) >= MIN_GCM_CIPHERTEXT_BYTES &&
    typeof v.updatedAt === 'number' &&
    Number.isFinite(v.updatedAt) &&
    v.updatedAt >= 0 &&
    typeof v.itemCount === 'number' &&
    Number.isFinite(v.itemCount) &&
    v.itemCount >= 0
  );
}

export type BackupParseErrorCode = 'fileTooLarge' | 'readFailed' | 'invalidFormat';

export class BackupParseError extends Error {
  readonly code: BackupParseErrorCode;

  constructor(code: BackupParseErrorCode) {
    super(code);
    this.name = 'BackupParseError';
    this.code = code;
  }
}

export async function parseVaultBackupFile(
  file: File,
  maxBytes: number = 10 * 1024 * 1024
): Promise<EncryptedVaultBlob> {
  if (file.size > maxBytes) {
    throw new BackupParseError('fileTooLarge');
  }

  let text: string;
  try {
    text = await file.text();
  } catch {
    throw new BackupParseError('readFailed');
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new BackupParseError('invalidFormat');
  }

  if (!isValidEncryptedVaultBlob(parsed)) {
    throw new BackupParseError('invalidFormat');
  }

  return parsed;
}

/**
 * Generates a non-extractable wrapping key stored in IndexedDB so biometric
 * verification can unwrap the AES-256 vault key without persisting plaintext passwords.
 */
export async function wrapVaultKeyForDevice(
  vaultKey: CryptoKey
): Promise<{ wrappingKey: CryptoKey; wrappedKeyBase64: string; ivBase64: string }> {
  const wrappingKey = await crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    false,
    ['wrapKey', 'unwrapKey']
  );

  const iv = new Uint8Array(IV_BYTES);
  crypto.getRandomValues(iv);

  const wrappedBuffer = await crypto.subtle.wrapKey('raw', vaultKey, wrappingKey, {
    name: 'AES-GCM',
    iv,
  });

  return {
    wrappingKey,
    wrappedKeyBase64: bytesToBase64(new Uint8Array(wrappedBuffer)),
    ivBase64: bytesToBase64(iv),
  };
}

export async function unwrapVaultKeyForDevice(
  wrappingKey: CryptoKey,
  wrappedKeyBase64: string,
  ivBase64: string
): Promise<CryptoKey> {
  const wrapped = base64ToBytes(wrappedKeyBase64);
  const iv = base64ToBytes(ivBase64);

  return crypto.subtle.unwrapKey(
    'raw',
    wrapped,
    wrappingKey,
    { name: 'AES-GCM', iv },
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Derives a non-extractable AES-256-GCM wrapping key via HKDF-SHA256 from
 * a 32-byte WebAuthn PRF authenticator output.
 */
export async function derivePrfWrappingKey(
  prfOutput: Uint8Array,
  prfSaltBase64: string
): Promise<CryptoKey> {
  const ikmBytes = toBufferSource(prfOutput);
  let ikm: CryptoKey;
  try {
    ikm = await crypto.subtle.importKey('raw', ikmBytes, 'HKDF', false, ['deriveKey']);
  } finally {
    ikmBytes.fill(0);
  }

  const salt = base64ToBytes(prfSaltBase64);
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt,
      info: PRF_HKDF_INFO,
    },
    ikm,
    { name: 'AES-GCM', length: 256 },
    false,
    ['wrapKey', 'unwrapKey']
  );
}

export async function wrapVaultKeyWithPrf(
  vaultKey: CryptoKey,
  prfOutput: Uint8Array,
  prfSaltBase64: string
): Promise<{ wrappedKeyBase64: string; ivBase64: string }> {
  const wrappingKey = await derivePrfWrappingKey(prfOutput, prfSaltBase64);
  const iv = new Uint8Array(IV_BYTES);
  crypto.getRandomValues(iv);

  const wrappedBuffer = await crypto.subtle.wrapKey('raw', vaultKey, wrappingKey, {
    name: 'AES-GCM',
    iv,
  });

  return {
    wrappedKeyBase64: bytesToBase64(new Uint8Array(wrappedBuffer)),
    ivBase64: bytesToBase64(iv),
  };
}

export async function unwrapVaultKeyWithPrf(
  prfOutput: Uint8Array,
  prfSaltBase64: string,
  wrappedKeyBase64: string,
  ivBase64: string
): Promise<CryptoKey> {
  const wrappingKey = await derivePrfWrappingKey(prfOutput, prfSaltBase64);
  return unwrapVaultKeyForDevice(wrappingKey, wrappedKeyBase64, ivBase64);
}

export async function computeVaultFingerprint(
  saltBase64: string,
  updatedAt: number
): Promise<string> {
  const data = new TextEncoder().encode(`${saltBase64}:${updatedAt}`);
  const digest = await crypto.subtle.digest('SHA-256', data);
  const bytes = new Uint8Array(digest).slice(0, 6);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0').toUpperCase())
    .join(':');
}

export interface PasswordGeneratorOptions {
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  numbers: boolean;
  symbols: boolean;
}

function randomInt(maxExclusive: number): number {
  if (!Number.isInteger(maxExclusive) || maxExclusive <= 0 || maxExclusive > 0x100000000) {
    throw new RangeError('maxExclusive must be an integer in (0, 2^32]');
  }
  const limit = Math.floor(0x100000000 / maxExclusive) * maxExclusive;
  const buf = new Uint32Array(1);
  let val = 0;
  do {
    crypto.getRandomValues(buf);
    val = buf[0];
  } while (val >= limit);
  return val % maxExclusive;
}

export function generateStrongPassword(
  opts: PasswordGeneratorOptions = {
    length: 18,
    uppercase: true,
    lowercase: true,
    numbers: true,
    symbols: true,
  }
): string {
  const targetLength = Math.max(0, Math.floor(opts.length));
  if (targetLength === 0) return '';

  // Intentionally omit visually ambiguous characters (I, O, l, 0, 1) to reduce transcription errors.
  const sets: string[] = [];
  if (opts.uppercase) sets.push('ABCDEFGHJKLMNPQRSTUVWXYZ');
  if (opts.lowercase) sets.push('abcdefghijkmnopqrstuvwxyz');
  if (opts.numbers) sets.push('23456789');
  if (opts.symbols) sets.push('!@#$%^&*-_=+?');

  if (sets.length === 0) {
    sets.push('abcdefghijkmnopqrstuvwxyz23456789');
  }

  const allChars = sets.join('');
  const chars: string[] = [];

  const requiredSets = [...sets];
  if (targetLength < requiredSets.length) {
    for (let i = requiredSets.length - 1; i > 0; i--) {
      const j = randomInt(i + 1);
      const tmp = requiredSets[i];
      requiredSets[i] = requiredSets[j];
      requiredSets[j] = tmp;
    }
    requiredSets.length = targetLength;
  }

  for (const set of requiredSets) {
    chars.push(set[randomInt(set.length)]);
  }

  while (chars.length < targetLength) {
    chars.push(allChars[randomInt(allChars.length)]);
  }

  // Fisher-Yates shuffle with CSPRNG
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    const tmp = chars[i];
    chars[i] = chars[j];
    chars[j] = tmp;
  }

  return chars.join('');
}

export type PasswordStrengthKey = 'empty' | 'weak' | 'fair' | 'strong' | 'vaultGrade';

export interface PasswordStrengthResult {
  score: 0 | 1 | 2 | 3 | 4;
  key: PasswordStrengthKey;
  entropyBits: number;
  barClass: string;
  textClass: string;
}

const COMMON_WEAK_WORDS = [
  'password',
  'passwd',
  'admin',
  'qwerty',
  'asdfgh',
  'zxcvbn',
  'welcome',
  'letmein',
  'iloveyou',
  'sunshine',
  'princess',
  'football',
  'baseball',
  'monkey',
  'dragon',
  'master',
  'shadow',
  'superman',
  'trustno',
  'nullcask',
  'secret',
  'login',
  'default',
  'changeme',
];

const SEQUENCES = [
  '01234567890',
  '09876543210',
  'abcdefghijklmnopqrstuvwxyz',
  'zyxwvutsrqponmlkjihgfedcba',
  'qwertyuiop',
  'poiuytrewq',
  'asdfghjkl',
  'lkjhgfdsa',
  'zxcvbnm',
  'mnbvcxz',
];

function normalizeLeet(input: string): string {
  return input
    .toLowerCase()
    .replace(/@/g, 'a')
    .replace(/0/g, 'o')
    .replace(/1/g, 'i')
    .replace(/3/g, 'e')
    .replace(/[$5]/g, 's')
    .replace(/7/g, 't');
}

function calculateSequencePenalty(lowerPassword: string): number {
  let penalty = 0;
  let i = 0;
  while (i < lowerPassword.length - 2) {
    let longestRun = 0;
    const candidate3 = lowerPassword.slice(i, i + 3);
    for (const seq of SEQUENCES) {
      const idx = seq.indexOf(candidate3);
      if (idx !== -1) {
        let runLen = 3;
        while (
          i + runLen < lowerPassword.length &&
          idx + runLen < seq.length &&
          lowerPassword[i + runLen] === seq[idx + runLen]
        ) {
          runLen++;
        }
        if (runLen > longestRun) {
          longestRun = runLen;
        }
      }
    }
    if (longestRun >= 3) {
      penalty += (longestRun - 1) * 5;
      i += longestRun;
    } else {
      i++;
    }
  }
  return penalty;
}

function calculateRepeatPenalty(codePoints: string[]): number {
  let penalty = 0;
  const n = codePoints.length;

  // Penalize runs of 3+ identical code points (e.g. "aaa", "1111")
  let i = 0;
  while (i < n) {
    let runEnd = i + 1;
    while (runEnd < n && codePoints[runEnd] === codePoints[i]) {
      runEnd++;
    }
    const runLen = runEnd - i;
    if (runLen >= 3) {
      penalty += (runLen - 1) * 6;
    }
    i = runEnd;
  }

  // Penalize consecutive repeated multi-character patterns (e.g. "abcabc", "Ab1!Ab1!")
  const maxUnitLen = Math.min(16, Math.floor(n / 2));
  let pos = 0;
  while (pos < n - 3) {
    let bestRepeatedChars = 0;
    let bestTotalSpan = 0;

    for (let unitLen = 2; unitLen <= maxUnitLen && pos + unitLen * 2 <= n; unitLen++) {
      let repeats = 1;
      while (pos + (repeats + 1) * unitLen <= n) {
        let matches = true;
        for (let k = 0; k < unitLen; k++) {
          if (codePoints[pos + k] !== codePoints[pos + repeats * unitLen + k]) {
            matches = false;
            break;
          }
        }
        if (!matches) break;
        repeats++;
      }

      if (repeats >= 2) {
        let allSame = true;
        for (let k = 1; k < unitLen; k++) {
          if (codePoints[pos + k] !== codePoints[pos]) {
            allSame = false;
            break;
          }
        }
        if (!allSame) {
          const repeatedChars = (repeats - 1) * unitLen;
          if (repeatedChars > bestRepeatedChars) {
            bestRepeatedChars = repeatedChars;
            bestTotalSpan = repeats * unitLen;
          }
        }
      }
    }

    if (bestRepeatedChars > 0) {
      penalty += bestRepeatedChars * 4;
      pos += bestTotalSpan;
    } else {
      pos++;
    }
  }

  return penalty;
}

export function evaluatePasswordStrength(password: string): PasswordStrengthResult {
  if (!password) {
    return {
      score: 0,
      key: 'empty',
      entropyBits: 0,
      barClass: 'bg-slate-700',
      textClass: 'text-[#8B95A9]',
    };
  }

  const codePoints = Array.from(password);
  const length = codePoints.length;

  let pool = 0;
  if (/[a-z]/.test(password)) pool += 26;
  if (/[A-Z]/.test(password)) pool += 26;
  if (/[0-9]/.test(password)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(password)) pool += 32;

  const uniqueRatio = new Set(codePoints).size / length;
  const rawEntropy = length * Math.log2(Math.max(pool, 2));
  let adjustedEntropy = rawEntropy * (0.65 + 0.35 * uniqueRatio);

  const lower = password.toLowerCase();
  const deleeted = normalizeLeet(password);

  let matchedWeakWordLen = 0;
  for (const word of COMMON_WEAK_WORDS) {
    if (lower.includes(word) || deleeted.includes(word)) {
      if (word.length > matchedWeakWordLen) {
        matchedWeakWordLen = word.length;
      }
    }
  }

  if (matchedWeakWordLen > 0) {
    adjustedEntropy -= Math.max(24, matchedWeakWordLen * 4.5);
    if (length <= matchedWeakWordLen + 5) {
      adjustedEntropy = Math.min(adjustedEntropy, 44);
    }
  }

  adjustedEntropy -= calculateSequencePenalty(lower);
  adjustedEntropy -= calculateRepeatPenalty(codePoints);

  const entropyBits = Math.max(0, Math.round(adjustedEntropy));

  if (length < 8 || entropyBits < 36) {
    return {
      score: 1,
      key: 'weak',
      entropyBits,
      barClass: 'bg-red-500',
      textClass: 'text-red-400',
    };
  }
  if (entropyBits < 55) {
    return {
      score: 2,
      key: 'fair',
      entropyBits,
      barClass: 'bg-amber-500',
      textClass: 'text-amber-400',
    };
  }
  if (entropyBits < 78) {
    return {
      score: 3,
      key: 'strong',
      entropyBits,
      barClass: 'bg-emerald-500',
      textClass: 'text-emerald-400',
    };
  }
  return {
    score: 4,
    key: 'vaultGrade',
    entropyBits,
    barClass: 'bg-emerald-400',
    textClass: 'text-emerald-300',
  };
}
