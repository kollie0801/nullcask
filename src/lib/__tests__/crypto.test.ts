import { describe, expect, it } from 'vitest';
import {
  ARGON2ID_HASH_LENGTH,
  ARGON2ID_ITERATIONS,
  ARGON2ID_MEMORY_KIB,
  ARGON2ID_PARALLELISM,
  ARGON2ID_VERSION,
  BackupParseError,
  DEFAULT_ARGON2ID_PARAMS,
  VAULT_FORMAT_VERSION,
  base64ToBytes,
  bytesToBase64,
  computeVaultFingerprint,
  createArgon2idKdfConfig,
  decryptBlobWithPassword,
  decryptVaultPayload,
  deriveVaultKey,
  deriveVaultKeyPair,
  encryptVaultPayload,
  evaluatePasswordStrength,
  generateSaltBase64,
  generateStrongPassword,
  isValidEncryptedVaultBlob,
  parseVaultBackupFile,
  unwrapVaultKeyForDevice,
  unwrapVaultKeyWithPrf,
  wrapVaultKeyForDevice,
  wrapVaultKeyWithPrf,
  type Argon2idParams,
  type PasswordGeneratorOptions,
} from '../crypto';
import type { Argon2idKdfConfig, EncryptedVaultBlob, VaultPayload } from '../../types/vault';

// Use the minimum accepted OWASP Argon2id parameters to keep the suite fast.
// Production defaults (64 MiB, 3 iterations, p=1) are asserted and exercised separately.
const TEST_KDF_PARAMS: Argon2idParams = {
  memoryKiB: 19_456,
  iterations: 1,
  parallelism: 1,
};
const PASSWORD = 'correct horse battery staple ✓';

function samplePayload(): VaultPayload {
  return {
    updatedAt: 1_700_000_000_000,
    credentials: [
      {
        id: 'cred-1',
        title: 'GitHub',
        username: 'octocat',
        password: 'p@ss-🔑-word',
        url: 'https://github.com',
        category: 'work',
        notes: '多語言 notes ノート',
        favorite: true,
        createdAt: 1_690_000_000_000,
        updatedAt: 1_700_000_000_000,
      },
      {
        id: 'cred-2',
        title: 'Bank',
        username: 'me',
        password: 'hunter2',
        url: '',
        category: 'finance',
        notes: '',
        favorite: false,
        createdAt: 1_690_000_000_000,
        updatedAt: 1_690_000_000_000,
      },
    ],
  };
}

async function makeV3Blob(password = PASSWORD, params: Argon2idParams = TEST_KDF_PARAMS) {
  const kdf = createArgon2idKdfConfig(generateSaltBase64(), params);
  const key = await deriveVaultKey(password, kdf);
  const payload = samplePayload();
  const blob = await encryptVaultPayload(payload, key, kdf);
  return { kdf, salt: kdf.salt, key, payload, blob };
}

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function validBlobFixture(): EncryptedVaultBlob {
  return {
    app: 'nullcask',
    version: 3,
    kdf: {
      algorithm: 'Argon2id',
      version: 19,
      memoryKiB: ARGON2ID_MEMORY_KIB,
      iterations: ARGON2ID_ITERATIONS,
      parallelism: ARGON2ID_PARALLELISM,
      salt: bytesToBase64(new Uint8Array(16).fill(7)),
    },
    cipher: { algorithm: 'AES-GCM', iv: bytesToBase64(new Uint8Array(12).fill(9)) },
    ciphertext: bytesToBase64(new Uint8Array(48).fill(3)),
    updatedAt: 1_700_000_000_000,
    itemCount: 2,
  };
}

function mutate(fn: (b: Record<string, any>) => void): unknown {
  const b = clone(validBlobFixture()) as unknown as Record<string, any>;
  fn(b);
  return b;
}

/* ------------------------------------------------------------------ */
/* Constants & encoding                                               */
/* ------------------------------------------------------------------ */

describe('constants and base64 helpers', () => {
  it('uses strong OWASP-grade Argon2id v3 defaults', () => {
    expect(VAULT_FORMAT_VERSION).toBe(3);
    expect(ARGON2ID_VERSION).toBe(19);
    expect(ARGON2ID_MEMORY_KIB).toBe(65_536);
    expect(ARGON2ID_ITERATIONS).toBe(3);
    expect(ARGON2ID_PARALLELISM).toBe(1);
    expect(ARGON2ID_HASH_LENGTH).toBe(32);
    expect(DEFAULT_ARGON2ID_PARAMS).toEqual({
      memoryKiB: 65_536,
      iterations: 3,
      parallelism: 1,
    });
  });

  it('round-trips arbitrary bytes through base64 (including large buffers)', () => {
    const bytes = new Uint8Array(100_000);
    for (let i = 0; i < bytes.length; i++) bytes[i] = (i * 31) & 0xff;
    const roundTripped = base64ToBytes(bytesToBase64(bytes));
    expect(roundTripped.length).toBe(bytes.length);
    expect(Array.from(roundTripped.subarray(0, 512))).toEqual(Array.from(bytes.subarray(0, 512)));
    expect(roundTripped.every((b, i) => b === bytes[i])).toBe(true);
  });
});

/* ------------------------------------------------------------------ */
/* Key derivation, salt & IV                                          */
/* ------------------------------------------------------------------ */

describe('deriveVaultKey (Argon2id)', () => {
  it('derives a non-extractable AES-GCM-256 key by default', async () => {
    const key = await deriveVaultKey(PASSWORD, generateSaltBase64(), TEST_KDF_PARAMS);
    expect(key.extractable).toBe(false);
    expect(key.algorithm.name).toBe('AES-GCM');
    expect((key.algorithm as AesKeyAlgorithm).length).toBe(256);
    expect(key.usages).toEqual(expect.arrayContaining(['encrypt', 'decrypt']));
  });

  it('derives an extractable key only when explicitly requested', async () => {
    const key = await deriveVaultKey(PASSWORD, generateSaltBase64(), TEST_KDF_PARAMS, true);
    expect(key.extractable).toBe(true);
  });

  it('round-trips a v3 blob with production 64 MiB / 3-iteration defaults', async () => {
    const { blob, payload } = await makeV3Blob(PASSWORD, DEFAULT_ARGON2ID_PARAMS);
    expect(blob.kdf.memoryKiB).toBe(65_536);
    expect(blob.kdf.iterations).toBe(3);
    expect(blob.kdf.parallelism).toBe(1);
    const { payload: decrypted } = await decryptBlobWithPassword(blob, PASSWORD);
    expect(decrypted).toEqual(payload);
  });

  it('rejects out-of-bounds KDF parameters', async () => {
    const invalidKdf: Argon2idKdfConfig = {
      algorithm: 'Argon2id',
      version: 19,
      memoryKiB: 1024,
      iterations: 1,
      parallelism: 1,
      salt: generateSaltBase64(),
    };
    await expect(deriveVaultKey(PASSWORD, invalidKdf)).rejects.toThrow(RangeError);
    await expect(deriveVaultKeyPair(PASSWORD, invalidKdf)).rejects.toThrow(RangeError);
  });

  it('deriveVaultKeyPair returns matching non-extractable and extractable keys from one KDF run', async () => {
    const kdf = createArgon2idKdfConfig(generateSaltBase64(), TEST_KDF_PARAMS);
    const { key, extractableKey } = await deriveVaultKeyPair(PASSWORD, kdf);
    expect(key.extractable).toBe(false);
    expect(extractableKey.extractable).toBe(true);

    const payload = samplePayload();
    const blob = await encryptVaultPayload(payload, key, kdf);
    await expect(decryptVaultPayload(blob, extractableKey)).resolves.toEqual(payload);

    const { wrappingKey, wrappedKeyBase64, ivBase64 } = await wrapVaultKeyForDevice(extractableKey);
    const unwrapped = await unwrapVaultKeyForDevice(wrappingKey, wrappedKeyBase64, ivBase64);
    expect(unwrapped.extractable).toBe(false);
    await expect(decryptVaultPayload(blob, unwrapped)).resolves.toEqual(payload);
  });
});

describe('computeVaultFingerprint', () => {
  it('produces a deterministic 6-byte uppercase hex fingerprint sensitive to salt and updatedAt', async () => {
    const saltA = generateSaltBase64();
    const saltB = generateSaltBase64();
    const fp1 = await computeVaultFingerprint(saltA, 1_700_000_000_000);
    const fp2 = await computeVaultFingerprint(saltA, 1_700_000_000_000);
    const fpDiffTime = await computeVaultFingerprint(saltA, 1_700_000_000_001);
    const fpDiffSalt = await computeVaultFingerprint(saltB, 1_700_000_000_000);

    expect(fp1).toMatch(/^[0-9A-F]{2}(?::[0-9A-F]{2}){5}$/);
    expect(fp1).toBe(fp2);
    expect(fp1).not.toBe(fpDiffTime);
    expect(fp1).not.toBe(fpDiffSalt);
  });
});

describe('biometric key wrapping (device-key & WebAuthn PRF)', () => {
  it('wraps and unwraps a vault key with a device wrapping key (unwrapped is non-extractable)', async () => {
    const kdf = createArgon2idKdfConfig(generateSaltBase64(), TEST_KDF_PARAMS);
    const extractableKey = await deriveVaultKey(PASSWORD, kdf, undefined, true);
    const payload = samplePayload();
    const blob = await encryptVaultPayload(payload, extractableKey, kdf);

    const { wrappingKey, wrappedKeyBase64, ivBase64 } = await wrapVaultKeyForDevice(extractableKey);
    expect(wrappingKey.extractable).toBe(false);

    const unwrapped = await unwrapVaultKeyForDevice(wrappingKey, wrappedKeyBase64, ivBase64);
    expect(unwrapped.extractable).toBe(false);
    await expect(decryptVaultPayload(blob, unwrapped)).resolves.toEqual(payload);
  });

  it('wraps and unwraps a vault key with WebAuthn PRF output via HKDF-SHA256', async () => {
    const kdf = createArgon2idKdfConfig(generateSaltBase64(), TEST_KDF_PARAMS);
    const extractableKey = await deriveVaultKey(PASSWORD, kdf, undefined, true);
    const payload = samplePayload();
    const blob = await encryptVaultPayload(payload, extractableKey, kdf);

    const prfOutput = new Uint8Array(32);
    crypto.getRandomValues(prfOutput);
    const prfSaltBase64 = generateSaltBase64();

    const { wrappedKeyBase64, ivBase64 } = await wrapVaultKeyWithPrf(
      extractableKey,
      prfOutput,
      prfSaltBase64
    );

    const unwrapped = await unwrapVaultKeyWithPrf(
      prfOutput,
      prfSaltBase64,
      wrappedKeyBase64,
      ivBase64
    );
    expect(unwrapped.extractable).toBe(false);
    await expect(decryptVaultPayload(blob, unwrapped)).resolves.toEqual(payload);

    // Wrong PRF output must fail unwrap
    const wrongPrf = new Uint8Array(prfOutput);
    wrongPrf[0] ^= 0xff;
    await expect(
      unwrapVaultKeyWithPrf(wrongPrf, prfSaltBase64, wrappedKeyBase64, ivBase64)
    ).rejects.toBeDefined();
  });
});

describe('salt and IV uniqueness', () => {
  it('generates unique 16-byte salts', () => {
    const salts = new Set<string>();
    for (let i = 0; i < 64; i++) {
      const salt = generateSaltBase64();
      expect(base64ToBytes(salt).length).toBe(16);
      salts.add(salt);
    }
    expect(salts.size).toBe(64);
  });

  it('uses a fresh 12-byte IV for every encryption of the same payload', async () => {
    const kdf = createArgon2idKdfConfig(generateSaltBase64(), TEST_KDF_PARAMS);
    const key = await deriveVaultKey(PASSWORD, kdf);
    const payload = samplePayload();
    const ivs = new Set<string>();
    const ciphertexts = new Set<string>();
    for (let i = 0; i < 16; i++) {
      const blob = await encryptVaultPayload(payload, key, kdf);
      expect(base64ToBytes(blob.cipher.iv).length).toBe(12);
      ivs.add(blob.cipher.iv);
      ciphertexts.add(blob.ciphertext);
    }
    expect(ivs.size).toBe(16);
    expect(ciphertexts.size).toBe(16);
  });
});

/* ------------------------------------------------------------------ */
/* Encrypt / decrypt                                                  */
/* ------------------------------------------------------------------ */

describe('encryptVaultPayload / decryptVaultPayload (v3 Argon2id with AAD)', () => {
  it('produces a well-formed version 3 blob', async () => {
    const { blob, kdf, payload } = await makeV3Blob();
    expect(blob.app).toBe('nullcask');
    expect(blob.version).toBe(3);
    expect(blob.kdf).toEqual(kdf);
    expect(blob.cipher.algorithm).toBe('AES-GCM');
    expect(blob.updatedAt).toBe(payload.updatedAt);
    expect(blob.itemCount).toBe(payload.credentials.length);
    expect(isValidEncryptedVaultBlob(blob)).toBe(true);
  });

  it('does not leak plaintext into the blob', async () => {
    const { blob } = await makeV3Blob();
    const serialized = JSON.stringify(blob);
    expect(serialized).not.toContain('octocat');
    expect(serialized).not.toContain('hunter2');
    expect(serialized).not.toContain('GitHub');
  });

  it('round-trips the payload with the same key', async () => {
    const { blob, key, payload } = await makeV3Blob();
    const decrypted = await decryptVaultPayload(blob, key);
    expect(decrypted).toEqual(payload);
  });

  it('round-trips via decryptBlobWithPassword and survives JSON serialization', async () => {
    const { blob, payload } = await makeV3Blob();
    const restored = JSON.parse(JSON.stringify(blob)) as EncryptedVaultBlob;
    const { payload: decrypted, key } = await decryptBlobWithPassword(restored, PASSWORD);
    expect(decrypted).toEqual(payload);
    expect(key.extractable).toBe(false);
  });

  it('creates default production Argon2id KDF config when params are omitted', () => {
    const kdf = createArgon2idKdfConfig();
    expect(kdf.algorithm).toBe('Argon2id');
    expect(kdf.version).toBe(19);
    expect(kdf.memoryKiB).toBe(ARGON2ID_MEMORY_KIB);
    expect(kdf.iterations).toBe(ARGON2ID_ITERATIONS);
    expect(kdf.parallelism).toBe(ARGON2ID_PARALLELISM);
    expect(base64ToBytes(kdf.salt).length).toBe(16);
  });

  it('rejects a wrong password', async () => {
    const { blob } = await makeV3Blob();
    await expect(decryptBlobWithPassword(blob, 'wrong password')).rejects.toBeDefined();
    await expect(decryptBlobWithPassword(blob, '')).rejects.toBeDefined();
  });

  it('rejects a key derived with a different salt', async () => {
    const { blob } = await makeV3Blob();
    const otherKey = await deriveVaultKey(PASSWORD, generateSaltBase64(), TEST_KDF_PARAMS);
    await expect(decryptVaultPayload(blob, otherKey)).rejects.toBeDefined();
  });

  it('rejects tampered ciphertext', async () => {
    const { blob, key } = await makeV3Blob();
    const bytes = base64ToBytes(blob.ciphertext);
    bytes[0] ^= 0x01;
    const tampered = { ...blob, ciphertext: bytesToBase64(bytes) };
    await expect(decryptVaultPayload(tampered, key)).rejects.toBeDefined();
  });

  it('rejects a tampered IV', async () => {
    const { blob, key } = await makeV3Blob();
    const iv = base64ToBytes(blob.cipher.iv);
    iv[0] ^= 0xff;
    const tampered = { ...blob, cipher: { ...blob.cipher, iv: bytesToBase64(iv) } };
    await expect(decryptVaultPayload(tampered, key)).rejects.toBeDefined();
  });
});

describe('AAD tamper rejection (v3)', () => {
  it('rejects when kdf.memoryKiB is changed', async () => {
    const { blob, key } = await makeV3Blob();
    const tampered = clone(blob);
    tampered.kdf.memoryKiB = 32_768;
    await expect(decryptVaultPayload(tampered, key)).rejects.toBeDefined();
  });

  it('rejects when kdf.iterations is changed', async () => {
    const { blob, key } = await makeV3Blob();
    const tampered = clone(blob);
    tampered.kdf.iterations = TEST_KDF_PARAMS.iterations + 1;
    await expect(decryptVaultPayload(tampered, key)).rejects.toBeDefined();
  });

  it('rejects when kdf.parallelism is changed', async () => {
    const { blob, key } = await makeV3Blob();
    const tampered = clone(blob);
    tampered.kdf.parallelism = 2;
    await expect(decryptVaultPayload(tampered, key)).rejects.toBeDefined();
  });

  it('rejects when kdf.salt metadata is changed', async () => {
    const { blob, key } = await makeV3Blob();
    const tampered = clone(blob);
    tampered.kdf.salt = generateSaltBase64();
    await expect(decryptVaultPayload(tampered, key)).rejects.toBeDefined();
  });

  it('rejects when app is changed', async () => {
    const { blob, key } = await makeV3Blob();
    const tampered = clone(blob) as unknown as Record<string, unknown>;
    tampered.app = 'evilcask';
    await expect(
      decryptVaultPayload(tampered as unknown as EncryptedVaultBlob, key)
    ).rejects.toBeDefined();
  });

  it('rejects when version is downgraded from 3 to 2', async () => {
    const { blob, key } = await makeV3Blob();
    const tampered = clone(blob) as unknown as Record<string, unknown>;
    tampered.version = 2;
    await expect(
      decryptVaultPayload(tampered as unknown as EncryptedVaultBlob, key)
    ).rejects.toBeDefined();
  });

  it('still decrypts the untouched original after tamper attempts', async () => {
    const { blob, key, payload } = await makeV3Blob();
    const tampered = clone(blob);
    tampered.kdf.iterations += 1;
    await expect(decryptVaultPayload(tampered, key)).rejects.toBeDefined();
    await expect(decryptVaultPayload(blob, key)).resolves.toEqual(payload);
  });
});

describe('decrypted payload sanitization', () => {
  it('normalizes malformed credential entries inside a valid ciphertext', async () => {
    const kdf = createArgon2idKdfConfig(generateSaltBase64(), TEST_KDF_PARAMS);
    const key = await deriveVaultKey(PASSWORD, kdf);
    const dirty = {
      updatedAt: 123,
      credentials: [
        null,
        'string-entry',
        { title: 42, category: 'not-a-category', favorite: 'yes' },
      ],
    } as unknown as VaultPayload;
    const blob = await encryptVaultPayload(dirty, key, kdf);
    const out = await decryptVaultPayload(blob, key);
    expect(out.updatedAt).toBe(123);
    expect(out.credentials).toHaveLength(1);
    const [c] = out.credentials;
    expect(c.title).toBe('');
    expect(c.category).toBe('other');
    expect(c.favorite).toBe(true);
    expect(typeof c.id).toBe('string');
    expect(c.id.length).toBeGreaterThan(0);
  });
});

/* ------------------------------------------------------------------ */
/* Blob validation                                                    */
/* ------------------------------------------------------------------ */

describe('isValidEncryptedVaultBlob', () => {
  it('accepts a valid v3 Argon2id blob', () => {
    expect(isValidEncryptedVaultBlob(validBlobFixture())).toBe(true);
  });

  it('rejects non-objects', () => {
    for (const v of [null, undefined, 0, 1, '', 'nullcask', true, [], () => {}]) {
      expect(isValidEncryptedVaultBlob(v)).toBe(false);
    }
  });

  it('rejects wrong app or unsupported versions (including legacy v1/v2)', () => {
    expect(isValidEncryptedVaultBlob(mutate((b) => (b.app = 'other')))).toBe(false);
    expect(isValidEncryptedVaultBlob(mutate((b) => delete b.app))).toBe(false);
    for (const version of [0, 1, 2, 4, '3', 3.5, null]) {
      expect(isValidEncryptedVaultBlob(mutate((b) => (b.version = version)))).toBe(false);
    }
  });

  it('rejects wrong KDF / cipher algorithms and Argon2 version', () => {
    expect(isValidEncryptedVaultBlob(mutate((b) => (b.kdf.algorithm = 'PBKDF2')))).toBe(false);
    expect(isValidEncryptedVaultBlob(mutate((b) => (b.kdf.algorithm = 'Argon2i')))).toBe(false);
    expect(isValidEncryptedVaultBlob(mutate((b) => (b.kdf.version = 16)))).toBe(false);
    expect(isValidEncryptedVaultBlob(mutate((b) => (b.cipher.algorithm = 'AES-CBC')))).toBe(
      false
    );
    expect(isValidEncryptedVaultBlob(mutate((b) => delete b.kdf))).toBe(false);
    expect(isValidEncryptedVaultBlob(mutate((b) => delete b.cipher))).toBe(false);
  });

  it('enforces Argon2id memoryKiB [19_456, 262_144], iterations [1, 10], and parallelism [1, 4]', () => {
    const withMem = (memoryKiB: unknown) =>
      isValidEncryptedVaultBlob(mutate((b) => (b.kdf.memoryKiB = memoryKiB)));
    expect(withMem(19_456)).toBe(true);
    expect(withMem(65_536)).toBe(true);
    expect(withMem(262_144)).toBe(true);
    expect(withMem(19_455)).toBe(false);
    expect(withMem(262_145)).toBe(false);
    expect(withMem(65_536.5)).toBe(false);
    expect(withMem('65536')).toBe(false);

    const withIter = (iterations: unknown) =>
      isValidEncryptedVaultBlob(mutate((b) => (b.kdf.iterations = iterations)));
    expect(withIter(1)).toBe(true);
    expect(withIter(10)).toBe(true);
    expect(withIter(0)).toBe(false);
    expect(withIter(11)).toBe(false);
    expect(withIter(2.5)).toBe(false);
    expect(withIter('3')).toBe(false);

    const withPar = (parallelism: unknown) =>
      isValidEncryptedVaultBlob(mutate((b) => (b.kdf.parallelism = parallelism)));
    expect(withPar(1)).toBe(true);
    expect(withPar(4)).toBe(true);
    expect(withPar(0)).toBe(false);
    expect(withPar(5)).toBe(false);
    expect(withPar(1.5)).toBe(false);

    const nan = clone(validBlobFixture());
    nan.kdf.memoryKiB = Number.NaN;
    expect(isValidEncryptedVaultBlob(nan)).toBe(false);
    const inf = clone(validBlobFixture());
    inf.kdf.iterations = Number.POSITIVE_INFINITY;
    expect(isValidEncryptedVaultBlob(inf)).toBe(false);
  });

  it('rejects short, empty, wrong-length, or invalid base64 in salt, iv, and ciphertext', () => {
    const cases: Array<(b: Record<string, any>) => void> = [
      (b) => (b.kdf.salt = ''),
      (b) => (b.kdf.salt = bytesToBase64(new Uint8Array(8).fill(1))),
      (b) => (b.kdf.salt = 'not base64!!'),
      (b) => (b.kdf.salt = 123),
      (b) => (b.cipher.iv = ''),
      (b) => (b.cipher.iv = '***'),
      (b) => (b.cipher.iv = bytesToBase64(new Uint8Array(11).fill(9))),
      (b) => (b.cipher.iv = bytesToBase64(new Uint8Array(13).fill(9))),
      (b) => (b.cipher.iv = bytesToBase64(new Uint8Array(16).fill(9))),
      (b) => delete b.cipher.iv,
      (b) => (b.ciphertext = ''),
      (b) => (b.ciphertext = bytesToBase64(new Uint8Array(1).fill(3))),
      (b) => (b.ciphertext = bytesToBase64(new Uint8Array(15).fill(3))),
      (b) => (b.ciphertext = 'ab$cd'),
      (b) => (b.ciphertext = null),
    ];
    for (const fn of cases) {
      expect(isValidEncryptedVaultBlob(mutate(fn))).toBe(false);
    }
    // Exact minimum valid lengths: 12-byte IV and 16-byte ciphertext (GCM auth tag)
    expect(
      isValidEncryptedVaultBlob(
        mutate((b) => {
          b.cipher.iv = bytesToBase64(new Uint8Array(12).fill(9));
          b.ciphertext = bytesToBase64(new Uint8Array(16).fill(3));
        })
      )
    ).toBe(true);
  });

  it('requires updatedAt to be a finite non-negative number', () => {
    expect(isValidEncryptedVaultBlob(mutate((b) => delete b.updatedAt))).toBe(false);
    expect(isValidEncryptedVaultBlob(mutate((b) => (b.updatedAt = -1)))).toBe(false);
    expect(isValidEncryptedVaultBlob(mutate((b) => (b.updatedAt = '1700000000000')))).toBe(false);
    expect(isValidEncryptedVaultBlob(mutate((b) => (b.updatedAt = null)))).toBe(false);
    const inf = clone(validBlobFixture());
    inf.updatedAt = Number.POSITIVE_INFINITY;
    expect(isValidEncryptedVaultBlob(inf)).toBe(false);
    expect(isValidEncryptedVaultBlob(mutate((b) => (b.updatedAt = 0)))).toBe(true);
  });

  it('requires itemCount to be a finite non-negative number', () => {
    expect(isValidEncryptedVaultBlob(mutate((b) => delete b.itemCount))).toBe(false);
    expect(isValidEncryptedVaultBlob(mutate((b) => (b.itemCount = -1)))).toBe(false);
    expect(isValidEncryptedVaultBlob(mutate((b) => (b.itemCount = '2')))).toBe(false);
    const nan = clone(validBlobFixture());
    nan.itemCount = Number.NaN;
    expect(isValidEncryptedVaultBlob(nan)).toBe(false);
    expect(isValidEncryptedVaultBlob(mutate((b) => (b.itemCount = 0)))).toBe(true);
  });
});

/* ------------------------------------------------------------------ */
/* Backup file parsing                                                */
/* ------------------------------------------------------------------ */

function jsonFile(content: string, name = 'backup.npvault'): File {
  return new File([content], name, { type: 'application/json' });
}

async function expectBackupError(promise: Promise<unknown>, code: string) {
  let caught: unknown;
  try {
    await promise;
  } catch (err) {
    caught = err;
  }
  expect(caught).toBeInstanceOf(BackupParseError);
  expect((caught as BackupParseError).code).toBe(code);
  expect((caught as BackupParseError).name).toBe('BackupParseError');
  expect(caught).toBeInstanceOf(Error);
}

describe('BackupParseError', () => {
  it('carries a typed code and a stable name', () => {
    const err = new BackupParseError('fileTooLarge');
    expect(err).toBeInstanceOf(Error);
    expect(err.name).toBe('BackupParseError');
    expect(err.code).toBe('fileTooLarge');
    expect(err.message).toBe('fileTooLarge');
  });
});

describe('parseVaultBackupFile', () => {
  it('parses a valid v3 Argon2id encrypted backup', async () => {
    const { blob, payload } = await makeV3Blob();
    const parsed = await parseVaultBackupFile(jsonFile(JSON.stringify(blob)));
    expect(parsed).toEqual(blob);
    const { payload: decrypted } = await decryptBlobWithPassword(parsed, PASSWORD);
    expect(decrypted).toEqual(payload);
  });

  it('rejects files larger than maxBytes with fileTooLarge', async () => {
    const content = JSON.stringify(validBlobFixture());
    await expectBackupError(parseVaultBackupFile(jsonFile(content), 16), 'fileTooLarge');
  });

  it('defaults to a 10 MiB cap', async () => {
    const big = 'x'.repeat(10 * 1024 * 1024 + 1);
    await expectBackupError(parseVaultBackupFile(jsonFile(big)), 'fileTooLarge');
  });

  it('checks size before reading file contents', async () => {
    let readCalled = false;
    const fake = {
      name: 'huge.npvault',
      type: 'application/json',
      size: 50 * 1024 * 1024,
      text: () => {
        readCalled = true;
        return Promise.resolve('{}');
      },
      arrayBuffer: () => {
        readCalled = true;
        return Promise.resolve(new ArrayBuffer(0));
      },
    } as unknown as File;
    await expectBackupError(parseVaultBackupFile(fake, 1024), 'fileTooLarge');
    expect(readCalled).toBe(false);
  });

  it('reports readFailed when the file cannot be read', async () => {
    const fake = {
      name: 'broken.npvault',
      type: 'application/json',
      size: 10,
      text: () => Promise.reject(new Error('NotReadableError')),
      arrayBuffer: () => Promise.reject(new Error('NotReadableError')),
    } as unknown as File;
    await expectBackupError(parseVaultBackupFile(fake), 'readFailed');
  });

  it('rejects malformed JSON with invalidFormat', async () => {
    await expectBackupError(parseVaultBackupFile(jsonFile('{not json')), 'invalidFormat');
    await expectBackupError(parseVaultBackupFile(jsonFile('')), 'invalidFormat');
  });

  it('rejects well-formed JSON with an invalid schema with invalidFormat', async () => {
    for (const content of [
      'null',
      '[]',
      '42',
      '"nullcask"',
      '{}',
      JSON.stringify({ ...validBlobFixture(), app: 'other' }),
      JSON.stringify({ ...validBlobFixture(), version: 2 }),
      JSON.stringify({ ...validBlobFixture(), version: 99 }),
      JSON.stringify(
        mutate((b) => {
          b.kdf.memoryKiB = 1_024;
        })
      ),
      JSON.stringify(mutate((b) => delete b.itemCount)),
    ]) {
      await expectBackupError(parseVaultBackupFile(jsonFile(content)), 'invalidFormat');
    }
  });
});

/* ------------------------------------------------------------------ */
/* Password generator                                                 */
/* ------------------------------------------------------------------ */

const UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
const LOWER = 'abcdefghijkmnopqrstuvwxyz';
const DIGITS = '23456789';
const AMBIGUOUS = /[IOl01]/;

function hasAny(str: string, set: string): boolean {
  return Array.from(str).some((c) => set.includes(c));
}

describe('generateStrongPassword', () => {
  it('defaults to 18 chars containing every character class', () => {
    for (let i = 0; i < 50; i++) {
      const pwd = generateStrongPassword();
      expect(pwd).toHaveLength(18);
      expect(hasAny(pwd, UPPER)).toBe(true);
      expect(hasAny(pwd, LOWER)).toBe(true);
      expect(hasAny(pwd, DIGITS)).toBe(true);
      expect(/[^A-Za-z0-9]/.test(pwd)).toBe(true);
    }
  });

  it('never emits visually ambiguous characters (I, O, l, 0, 1)', () => {
    for (let i = 0; i < 200; i++) {
      expect(AMBIGUOUS.test(generateStrongPassword())).toBe(false);
    }
  });

  it('honours requested length', () => {
    for (const length of [4, 8, 12, 32, 64, 128]) {
      const opts: PasswordGeneratorOptions = {
        length,
        uppercase: true,
        lowercase: true,
        numbers: true,
        symbols: true,
      };
      expect(generateStrongPassword(opts)).toHaveLength(length);
    }
  });

  it('only uses enabled character classes and always includes each one', () => {
    const combos: Array<[Partial<PasswordGeneratorOptions>, RegExp]> = [
      [{ uppercase: true }, /^[A-Z]+$/],
      [{ lowercase: true }, /^[a-z]+$/],
      [{ numbers: true }, /^[0-9]+$/],
      [{ symbols: true }, /^[^A-Za-z0-9]+$/],
      [{ uppercase: true, numbers: true }, /^[A-Z0-9]+$/],
      [{ lowercase: true, symbols: true }, /^[^A-Z0-9]+$/],
    ];
    for (const [flags, pattern] of combos) {
      const opts: PasswordGeneratorOptions = {
        length: 16,
        uppercase: false,
        lowercase: false,
        numbers: false,
        symbols: false,
        ...flags,
      };
      for (let i = 0; i < 20; i++) {
        const pwd = generateStrongPassword(opts);
        expect(pwd).toHaveLength(16);
        expect(pattern.test(pwd)).toBe(true);
        if (opts.uppercase) expect(hasAny(pwd, UPPER)).toBe(true);
        if (opts.lowercase) expect(hasAny(pwd, LOWER)).toBe(true);
        if (opts.numbers) expect(hasAny(pwd, DIGITS)).toBe(true);
        if (opts.symbols) expect(/[^A-Za-z0-9]/.test(pwd)).toBe(true);
      }
    }
  });

  it('falls back to a safe alphanumeric set when every class is disabled', () => {
    const pwd = generateStrongPassword({
      length: 20,
      uppercase: false,
      lowercase: false,
      numbers: false,
      symbols: false,
    });
    expect(pwd).toHaveLength(20);
    expect(/^[a-z0-9]+$/.test(pwd)).toBe(true);
    expect(AMBIGUOUS.test(pwd)).toBe(false);
  });

  it('honours exact length when length is smaller than the number of enabled classes', () => {
    for (const length of [0, 1, 2, 3]) {
      const pwd = generateStrongPassword({
        length,
        uppercase: true,
        lowercase: true,
        numbers: true,
        symbols: true,
      });
      expect(pwd).toHaveLength(length);
      expect(AMBIGUOUS.test(pwd)).toBe(false);
    }
  });

  it('produces unique passwords across many calls', () => {
    const seen = new Set<string>();
    for (let i = 0; i < 500; i++) seen.add(generateStrongPassword());
    expect(seen.size).toBe(500);
  });

  it('is roughly uniform over the character pool (no gross modulo bias)', () => {
    const counts = new Map<string, number>();
    const opts: PasswordGeneratorOptions = {
      length: 64,
      uppercase: false,
      lowercase: false,
      numbers: true,
      symbols: false,
    };
    const rounds = 400;
    for (let i = 0; i < rounds; i++) {
      for (const c of generateStrongPassword(opts)) counts.set(c, (counts.get(c) ?? 0) + 1);
    }
    expect(counts.size).toBe(DIGITS.length);
    const expected = (rounds * 64) / DIGITS.length;
    for (const n of counts.values()) {
      expect(n).toBeGreaterThan(expected * 0.85);
      expect(n).toBeLessThan(expected * 1.15);
    }
  });
});

/* ------------------------------------------------------------------ */
/* Password strength                                                  */
/* ------------------------------------------------------------------ */

describe('evaluatePasswordStrength', () => {
  it('reports empty for an empty string', () => {
    const r = evaluatePasswordStrength('');
    expect(r.key).toBe('empty');
    expect(r.score).toBe(0);
    expect(r.entropyBits).toBe(0);
  });

  it('rates short passwords as weak', () => {
    for (const pwd of ['a', 'abc', 'Ab1!', 'Xy7$kQ2']) {
      expect(evaluatePasswordStrength(pwd).key).toBe('weak');
    }
  });

  it('does not rate "Password123!" as strong or vault-grade', () => {
    const r = evaluatePasswordStrength('Password123!');
    expect(r.score).toBeLessThanOrEqual(2);
    expect(['weak', 'fair']).toContain(r.key);
  });

  it('penalizes common weak words and keyboard / alphabet / digit sequences', () => {
    const weakish = [
      'password',
      'Password1',
      'P@ssw0rd123!',
      'admin12345',
      'Admin@123456',
      'qwerty123',
      'Qwertyuiop!1',
      'welcome2024',
      'Welcome@2024',
      'letmein!!',
      'Letmein12345',
      'abcd1234',
      'Abcdefgh123!',
      '12345678',
      '1234567890ab',
    ];
    for (const pwd of weakish) {
      const r = evaluatePasswordStrength(pwd);
      // Include the password in the compared object so failures name the culprit.
      expect({ pwd, key: r.key, atMostFair: r.score <= 2 }).toMatchObject({ pwd, atMostFair: true });
    }
  });

  it('penalizes repeated patterns', () => {
    for (const pwd of ['aaaaaaaaaaaa', 'abcabcabcabc', 'Ab1!Ab1!Ab1!Ab1!', 'zzzzzzzzzzzzzzzzzzzz']) {
      const r = evaluatePasswordStrength(pwd);
      expect({ pwd, key: r.key, atMostFair: r.score <= 2 }).toMatchObject({ pwd, atMostFair: true });
    }
  });

  it('rates the penalized variant lower than an equally long random password', () => {
    const weak = evaluatePasswordStrength('Password123!');
    const random = evaluatePasswordStrength('vT7#qL9$wR2m');
    expect(random.entropyBits).toBeGreaterThan(weak.entropyBits);
    expect(random.score).toBeGreaterThan(weak.score);
  });

  it('rates long generated passwords as vault-grade', () => {
    for (let i = 0; i < 20; i++) {
      const r = evaluatePasswordStrength(generateStrongPassword());
      expect(r.score).toBeGreaterThanOrEqual(3);
    }
    for (let i = 0; i < 20; i++) {
      const pwd = generateStrongPassword({
        length: 24,
        uppercase: true,
        lowercase: true,
        numbers: true,
        symbols: true,
      });
      expect(evaluatePasswordStrength(pwd).key).toBe('vaultGrade');
    }
  });

  it('counts Unicode code points, not UTF-16 code units', () => {
    // 7 astral-plane emoji = 7 code points but 14 UTF-16 code units.
    const sevenEmoji = '😀😁😂🤣😃😄😅';
    expect(sevenEmoji.length).toBe(14);
    expect(Array.from(sevenEmoji)).toHaveLength(7);
    expect(evaluatePasswordStrength(sevenEmoji).key).toBe('weak');
  });

  it('does not over-penalize uniqueness for astral characters', () => {
    // 20 distinct code points mixing CJK, emoji, and ASCII.
    const pwd = '🔐鍵🦊Zq9#密碼🌊Lm4$ノート🎲Xw';
    expect(Array.from(pwd).length).toBe(20);
    expect(evaluatePasswordStrength(pwd).score).toBeGreaterThanOrEqual(3);
  });

  it('is monotonic-ish: score is always within 0..4 and entropy non-negative', () => {
    for (const pwd of ['x', 'Password123!', '😀', 'a'.repeat(200), generateStrongPassword()]) {
      const r = evaluatePasswordStrength(pwd);
      expect(r.score).toBeGreaterThanOrEqual(0);
      expect(r.score).toBeLessThanOrEqual(4);
      expect(r.entropyBits).toBeGreaterThanOrEqual(0);
      expect(typeof r.barClass).toBe('string');
      expect(typeof r.textClass).toBe('string');
    }
  });
});
