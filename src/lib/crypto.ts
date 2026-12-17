import {
  ALL_CATEGORIES,
  type CredentialCategory,
  type EncryptedVaultBlob,
  type VaultCredential,
  type VaultPayload,
} from '../types/vault';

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

export const PBKDF2_ITERATIONS = 600_000;
const MIN_PBKDF2_ITERATIONS = 100_000;
const MAX_PBKDF2_ITERATIONS = 2_000_000;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const BASE64_CHUNK_SIZE = 0x8000;
const BASE64_PATTERN = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const PRF_HKDF_INFO = new TextEncoder().encode('nullcask:webauthn-prf:vault-wrap:v1');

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

function isNonEmptyValidBase64(value: unknown): value is string {
  if (typeof value !== 'string' || value.length === 0 || value.length % 4 !== 0) {
    return false;
  }
  if (!BASE64_PATTERN.test(value)) {
    return false;
  }
  try {
    return base64ToBytes(value).length > 0;
  } catch {
    return false;
  }
}

export function generateSaltBase64(): string {
  const salt = new Uint8Array(SALT_BYTES);
  crypto.getRandomValues(salt);
  return bytesToBase64(salt);
}

function buildVaultAAD(
  blob: Pick<EncryptedVaultBlob, 'app' | 'version' | 'kdf'>
): Uint8Array<ArrayBuffer> {
  const canonical = JSON.stringify({
    app: blob.app,
    version: blob.version,
    kdf: {
      algorithm: blob.kdf.algorithm,
      hash: blob.kdf.hash,
      iterations: blob.kdf.iterations,
      salt: blob.kdf.salt,
    },
  });
  return toBufferSource(new TextEncoder().encode(canonical));
}

export async function deriveVaultKey(
  masterPassword: string,
  saltBase64: string,
  iterations: number = PBKDF2_ITERATIONS,
  extractable: boolean = false
): Promise<CryptoKey> {
  const encoder = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    'raw',
    toBufferSource(encoder.encode(masterPassword)),
    'PBKDF2',
    false,
    ['deriveKey']
  );

  const salt = toBufferSource(base64ToBytes(saltBase64));
  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt,
      iterations,
      hash: 'SHA-256',
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    extractable,
    ['encrypt', 'decrypt']
  );
}

export async function encryptVaultPayload(
  payload: VaultPayload,
  vaultKey: CryptoKey,
  saltBase64: string,
  iterations: number = PBKDF2_ITERATIONS
): Promise<EncryptedVaultBlob> {
  const iv = new Uint8Array(IV_BYTES);
  crypto.getRandomValues(iv);

  const kdf = {
    algorithm: 'PBKDF2' as const,
    hash: 'SHA-256' as const,
    iterations,
    salt: saltBase64,
  };

  const additionalData = buildVaultAAD({
    app: 'nullcask',
    version: 2,
    kdf,
  });

  const plaintextBytes = toBufferSource(new TextEncoder().encode(JSON.stringify(payload)));
  const encryptedBuffer = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: toBufferSource(iv), additionalData },
    vaultKey,
    plaintextBytes
  );

  return {
    app: 'nullcask',
    version: 2,
    kdf,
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
  const iv = toBufferSource(base64ToBytes(blob.cipher.iv));
  const ciphertext = toBufferSource(base64ToBytes(blob.ciphertext));

  const decryptParams: AesGcmParams =
    blob.version === 2
      ? { name: 'AES-GCM', iv, additionalData: buildVaultAAD(blob) }
      : { name: 'AES-GCM', iv };

  const decryptedBuffer = await crypto.subtle.decrypt(decryptParams, vaultKey, ciphertext);

  const json = new TextDecoder().decode(decryptedBuffer);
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
  const key = await deriveVaultKey(password, blob.kdf.salt, blob.kdf.iterations, extractable);
  const payload = await decryptVaultPayload(blob, key);
  return { payload, key };
}

export function isValidEncryptedVaultBlob(value: unknown): value is EncryptedVaultBlob {
  if (!value || typeof value !== 'object') return false;
  const v = value as Partial<EncryptedVaultBlob>;
  return (
    v.app === 'nullcask' &&
    (v.version === 1 || v.version === 2) &&
    v.kdf?.algorithm === 'PBKDF2' &&
    v.kdf?.hash === 'SHA-256' &&
    typeof v.kdf?.iterations === 'number' &&
    Number.isInteger(v.kdf.iterations) &&
    v.kdf.iterations >= MIN_PBKDF2_ITERATIONS &&
    v.kdf.iterations <= MAX_PBKDF2_ITERATIONS &&
    isNonEmptyValidBase64(v.kdf?.salt) &&
    v.cipher?.algorithm === 'AES-GCM' &&
    isNonEmptyValidBase64(v.cipher?.iv) &&
    isNonEmptyValidBase64(v.ciphertext) &&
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
    iv: toBufferSource(iv),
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
  const wrapped = toBufferSource(base64ToBytes(wrappedKeyBase64));
  const iv = toBufferSource(base64ToBytes(ivBase64));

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
  const ikm = await crypto.subtle.importKey(
    'raw',
    toBufferSource(prfOutput),
    'HKDF',
    false,
    ['deriveKey']
  );

  const salt = toBufferSource(base64ToBytes(prfSaltBase64));
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt,
      info: toBufferSource(PRF_HKDF_INFO),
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
    iv: toBufferSource(iv),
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
  const data = toBufferSource(new TextEncoder().encode(`${saltBase64}:${updatedAt}`));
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
