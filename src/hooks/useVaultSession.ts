import { useCallback, useEffect, useRef, useState } from 'react';
import type { Translations } from '../i18n/types';
import {
  createArgon2idKdfConfig,
  decryptBlobWithPassword,
  decryptVaultPayload,
  deriveVaultKey,
  deriveVaultKeyPair,
  encryptVaultPayload,
  generateStrongPassword,
  isValidEncryptedVaultBlob,
  unwrapVaultKeyForDevice,
  unwrapVaultKeyWithPrf,
  wrapVaultKeyForDevice,
  wrapVaultKeyWithPrf,
} from '../lib/crypto';
import {
  clearAllVaultStorage,
  commitVaultState,
  loadBiometricRecord,
  loadEncryptedVault,
  loadSecuritySettings,
  saveBiometricRecord,
  saveEncryptedVault,
  saveSecuritySettings,
  type BiometricKeyRecord,
} from '../lib/storage';
import {
  checkBiometricSupport,
  registerPlatformBiometric,
  verifyPlatformBiometric,
  type BiometricRegistrationResult,
  type BiometricSupportStatus,
} from '../lib/webauthn';
import {
  DEFAULT_SECURITY_SETTINGS,
  type Argon2idKdfConfig,
  type CredentialInput,
  type EncryptedVaultBlob,
  type LockReason,
  type SecuritySettings,
  type VaultCredential,
  type VaultPayload,
} from '../types/vault';

export type AppStage = 'booting' | 'storage-error' | 'onboarding' | 'locked' | 'unlocked';

export type VaultAuthErrorDescriptor =
  | { kind: 'noVault' }
  | { kind: 'lockedOutWait'; waitSeconds: number }
  | { kind: 'lockedOutTriggered'; attempts: number; durationMs: number }
  | { kind: 'wrongWithRemaining'; remaining: number }
  | { kind: 'lockedOutBiometric' }
  | { kind: 'noBiometricRecord' }
  | { kind: 'biometricNotVerified' }
  | { kind: 'biometricKeyMismatch' }
  | { kind: 'decryptSystemError' };

export class VaultAuthError extends Error {
  readonly descriptor: VaultAuthErrorDescriptor;

  constructor(descriptor: VaultAuthErrorDescriptor) {
    super(descriptor.kind);
    this.name = 'VaultAuthError';
    this.descriptor = descriptor;
  }
}

// Progressive brute-force cooldown tiers: 30s -> 2m -> 10m -> 30m
const LOCKOUT_DURATIONS_MS = [30_000, 120_000, 600_000, 1_800_000] as const;

function isDecryptAuthError(err: unknown): boolean {
  return (
    (err instanceof DOMException && err.name === 'OperationError') ||
    (typeof err === 'object' &&
      err !== null &&
      'name' in err &&
      (err as { name?: unknown }).name === 'OperationError')
  );
}

async function buildWrappedBiometricRecord(
  registration: BiometricRegistrationResult,
  extractableKey: CryptoKey
): Promise<BiometricKeyRecord> {
  if (registration.prfOutput && registration.prfSaltBase64) {
    try {
      const wrapped = await wrapVaultKeyWithPrf(
        extractableKey,
        registration.prfOutput,
        registration.prfSaltBase64
      );
      return {
        mode: 'prf',
        credentialId: registration.credentialId,
        prfSaltBase64: registration.prfSaltBase64,
        wrappedKeyBase64: wrapped.wrappedKeyBase64,
        ivBase64: wrapped.ivBase64,
        createdAt: Date.now(),
      };
    } finally {
      registration.prfOutput.fill(0);
    }
  }

  const wrapped = await wrapVaultKeyForDevice(extractableKey);
  return {
    mode: 'device-key',
    credentialId: registration.credentialId,
    wrappingKey: wrapped.wrappingKey,
    wrappedKeyBase64: wrapped.wrappedKeyBase64,
    ivBase64: wrapped.ivBase64,
    createdAt: Date.now(),
  };
}

function buildSampleCredentials(samples: Translations['runtime']['samples']): VaultCredential[] {
  const now = Date.now();
  return [
    {
      id: crypto.randomUUID(),
      title: samples.bankTitle,
      username: 'member.demo@bank.example',
      password: generateStrongPassword({
        length: 16,
        uppercase: true,
        lowercase: true,
        numbers: true,
        symbols: true,
      }),
      url: 'https://ebank.example.com',
      category: 'finance',
      notes: samples.bankNotes,
      favorite: true,
      createdAt: now - 1000 * 60 * 60 * 48,
      updatedAt: now - 1000 * 60 * 60 * 6,
    },
    {
      id: crypto.randomUUID(),
      title: samples.githubTitle,
      username: 'dev.nullcask@example.com',
      password: generateStrongPassword({
        length: 20,
        uppercase: true,
        lowercase: true,
        numbers: true,
        symbols: true,
      }),
      url: 'https://github.com/login',
      category: 'work',
      notes: samples.githubNotes,
      favorite: true,
      createdAt: now - 1000 * 60 * 60 * 96,
      updatedAt: now - 1000 * 60 * 35,
    },
    {
      id: crypto.randomUUID(),
      title: samples.shopTitle,
      username: 'shop.demo@example.com',
      password: generateStrongPassword({
        length: 14,
        uppercase: true,
        lowercase: true,
        numbers: true,
        symbols: false,
      }),
      url: 'https://shop.example.com',
      category: 'shopping',
      notes: '',
      favorite: false,
      createdAt: now - 1000 * 60 * 60 * 120,
      updatedAt: now - 1000 * 60 * 60 * 24,
    },
  ];
}

interface UseVaultSessionOptions {
  t: Translations;
  onToast: (message: string) => void;
  onLocked?: () => void;
  onReset?: () => void;
}

export function useVaultSession({ t, onToast, onLocked, onReset }: UseVaultSessionOptions) {
  const [stage, setStage] = useState<AppStage>('booting');
  const [encryptedBlob, setEncryptedBlob] = useState<EncryptedVaultBlob | null>(null);
  const [settings, setSettings] = useState<SecuritySettings>(DEFAULT_SECURITY_SETTINGS);
  const [biometricSupport, setBiometricSupport] = useState<BiometricSupportStatus>({
    supported: false,
    inIframe: false,
    reasonKey: 'cannotReadStatus',
  });
  const [lockReason, setLockReason] = useState<LockReason>('initial');
  const [credentials, setCredentials] = useState<VaultCredential[]>([]);

  // Sensitive non-extractable key material — held strictly in memory while unlocked
  const vaultKeyRef = useRef<CryptoKey | null>(null);
  const vaultKdfRef = useRef<Argon2idKdfConfig | null>(null);
  const sessionEpochRef = useRef<number>(0);

  const credentialsRef = useRef<VaultCredential[]>([]);
  const settingsRef = useRef<SecuritySettings>(DEFAULT_SECURITY_SETTINGS);
  const encryptedBlobRef = useRef<EncryptedVaultBlob | null>(null);

  const tRef = useRef(t);
  const onToastRef = useRef(onToast);
  const onLockedRef = useRef(onLocked);
  const onResetRef = useRef(onReset);

  useEffect(() => {
    tRef.current = t;
    onToastRef.current = onToast;
    onLockedRef.current = onLocked;
    onResetRef.current = onReset;
  }, [t, onToast, onLocked, onReset]);

  // Serialized async write queue preventing concurrent AES-GCM/IDB write races
  const writeQueueRef = useRef<Promise<void>>(Promise.resolve());

  const enqueueWrite = useCallback(<T,>(task: () => Promise<T>): Promise<T> => {
    const result = writeQueueRef.current.then(task, task);
    writeQueueRef.current = result.then(
      () => undefined,
      () => undefined
    );
    return result;
  }, []);

  const updateSettingsState = useCallback((next: SecuritySettings) => {
    settingsRef.current = next;
    setSettings(next);
  }, []);

  const updateCredentialsState = useCallback((next: VaultCredential[]) => {
    credentialsRef.current = next;
    setCredentials(next);
  }, []);

  const updateBlobState = useCallback((next: EncryptedVaultBlob | null) => {
    encryptedBlobRef.current = next;
    setEncryptedBlob(next);
  }, []);

  const bootSeqRef = useRef<number>(0);
  const mountedRef = useRef<boolean>(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const retryBoot = useCallback(async () => {
    const bootId = ++bootSeqRef.current;
    setStage('booting');
    try {
      const [blob, savedSettings, bioStatus] = await Promise.all([
        loadEncryptedVault(),
        loadSecuritySettings(),
        checkBiometricSupport(),
      ]);
      if (!mountedRef.current || bootId !== bootSeqRef.current) return;
      setBiometricSupport(bioStatus);
      updateSettingsState(savedSettings);
      if (blob) {
        if (!isValidEncryptedVaultBlob(blob)) {
          setStage('storage-error');
          return;
        }
        updateBlobState(blob);
        setStage('locked');
        setLockReason('initial');
      } else {
        setStage('onboarding');
      }
    } catch {
      if (mountedRef.current && bootId === bootSeqRef.current) {
        setStage('storage-error');
      }
    }
  }, [updateBlobState, updateSettingsState]);

  useEffect(() => {
    void retryBoot();
  }, [retryBoot]);

  const persistCredentialsNow = useCallback(
    async (
      nextList: VaultCredential[],
      keyOverride?: CryptoKey,
      kdfOverride?: Argon2idKdfConfig,
      expectedEpoch?: number
    ): Promise<EncryptedVaultBlob> => {
      const activeKey = keyOverride ?? vaultKeyRef.current;
      const activeKdf = kdfOverride ?? vaultKdfRef.current;
      if (!activeKey || !activeKdf) {
        throw new Error(tRef.current.runtime.errNoVault);
      }
      if (expectedEpoch !== undefined && sessionEpochRef.current !== expectedEpoch) {
        throw new Error(tRef.current.runtime.errNoVault);
      }

      const updatedAt = Date.now();
      const blob = await encryptVaultPayload(
        { credentials: nextList, updatedAt },
        activeKey,
        activeKdf
      );

      if (expectedEpoch !== undefined && sessionEpochRef.current !== expectedEpoch) {
        throw new Error(tRef.current.runtime.errNoVault);
      }

      await saveEncryptedVault(blob);
      // Sync committed blob into memory immediately even if lockVault() raced the write.
      updateBlobState(blob);

      if (expectedEpoch !== undefined && sessionEpochRef.current !== expectedEpoch) {
        throw new Error(tRef.current.runtime.errNoVault);
      }

      updateCredentialsState(nextList);
      return blob;
    },
    [updateBlobState, updateCredentialsState]
  );

  const clearLockoutIfNeeded = useCallback(async () => {
    const cur = settingsRef.current;
    if (cur.failedAttempts > 0 || cur.lockoutLevel > 0 || cur.lockoutUntil !== null) {
      const cleared: SecuritySettings = {
        ...cur,
        failedAttempts: 0,
        lockoutLevel: 0,
        lockoutUntil: null,
      };
      await saveSecuritySettings(cleared);
      updateSettingsState(cleared);
    }
  }, [updateSettingsState]);

  const completeUnlock = useCallback(
    (key: CryptoKey, kdf: Argon2idKdfConfig, loadedCredentials: VaultCredential[]) => {
      vaultKeyRef.current = key;
      vaultKdfRef.current = kdf;
      updateCredentialsState(loadedCredentials);
      setStage('unlocked');
      setLockReason(null);
    },
    [updateCredentialsState]
  );

  const lockVault = useCallback(
    (reason: LockReason = 'manual') => {
      sessionEpochRef.current += 1;
      vaultKeyRef.current = null;
      vaultKdfRef.current = null;
      updateCredentialsState([]);
      setLockReason(reason);
      setStage('locked');
      onLockedRef.current?.();
    },
    [updateCredentialsState]
  );

  const createVault = useCallback(
    async ({
      masterPassword,
      seedSamples,
      enableBiometric,
    }: {
      masterPassword: string;
      seedSamples: boolean;
      enableBiometric: boolean;
    }): Promise<string | null> => {
      const startEpoch = sessionEpochRef.current;
      return enqueueWrite(async () => {
        if (sessionEpochRef.current !== startEpoch) {
          return null;
        }

        const kdf = createArgon2idKdfConfig();
        let key: CryptoKey;
        let extractableKey: CryptoKey | undefined;
        if (enableBiometric) {
          const derived = await deriveVaultKeyPair(masterPassword, kdf);
          key = derived.key;
          extractableKey = derived.extractableKey;
        } else {
          key = await deriveVaultKey(masterPassword, kdf, undefined, false);
        }

        const initialCredentials = seedSamples
          ? buildSampleCredentials(tRef.current.runtime.samples)
          : [];

        await persistCredentialsNow(initialCredentials, key, kdf, startEpoch);

        let nextSettings: SecuritySettings = { ...DEFAULT_SECURITY_SETTINGS };
        let bioRecord: BiometricKeyRecord | undefined;
        if (enableBiometric && extractableKey) {
          try {
            const registration = await registerPlatformBiometric(tRef.current.webauthn);
            if (sessionEpochRef.current === startEpoch) {
              bioRecord = await buildWrappedBiometricRecord(registration, extractableKey);
              nextSettings = {
                ...nextSettings,
                biometricEnabled: true,
                biometricCredentialId: registration.credentialId,
                biometricRegisteredAt: Date.now(),
              };
            } else {
              registration.prfOutput?.fill(0);
            }
          } catch {
            // Non-fatal: vault is already created; biometric can be enabled in Security Settings
          }
        }

        if (sessionEpochRef.current !== startEpoch) {
          return null;
        }

        await commitVaultState({
          settings: nextSettings,
          ...(bioRecord ? { biometric: bioRecord } : {}),
        });
        updateSettingsState(nextSettings);

        if (sessionEpochRef.current !== startEpoch) {
          return null;
        }

        completeUnlock(key, kdf, initialCredentials);
        onToastRef.current(tRef.current.runtime.vaultCreatedToast);
        return initialCredentials[0]?.id ?? null;
      });
    },
    [completeUnlock, enqueueWrite, persistCredentialsNow, updateSettingsState]
  );

  const restoreVault = useCallback(
    async (
      blob: EncryptedVaultBlob,
      restoredCredentials: VaultCredential[],
      key: CryptoKey
    ): Promise<string | null> => {
      const startEpoch = sessionEpochRef.current;
      return enqueueWrite(async () => {
        if (sessionEpochRef.current !== startEpoch) {
          return null;
        }
        const resetSettings: SecuritySettings = {
          ...settingsRef.current,
          failedAttempts: 0,
          lockoutLevel: 0,
          lockoutUntil: null,
          biometricEnabled: false,
          biometricCredentialId: null,
          biometricRegisteredAt: null,
        };
        await commitVaultState({
          blob,
          settings: resetSettings,
          biometric: null,
        });
        updateSettingsState(resetSettings);
        updateBlobState(blob);
        if (sessionEpochRef.current !== startEpoch) {
          return null;
        }
        completeUnlock(key, blob.kdf, restoredCredentials);
        onToastRef.current(tRef.current.runtime.restoredToast(restoredCredentials.length));
        return restoredCredentials[0]?.id ?? null;
      });
    },
    [completeUnlock, enqueueWrite, updateBlobState, updateSettingsState]
  );

  const unlockWithPassword = useCallback(
    async (password: string): Promise<string | null> => {
      const startEpoch = sessionEpochRef.current;
      return enqueueWrite(async () => {
        if (sessionEpochRef.current !== startEpoch) {
          return null;
        }
        const blob = encryptedBlobRef.current;
        if (!blob) throw new VaultAuthError({ kind: 'noVault' });

        const cur = settingsRef.current;
        const now = Date.now();
        if (cur.lockoutUntil && now < cur.lockoutUntil) {
          const waitSeconds = Math.ceil((cur.lockoutUntil - now) / 1000);
          throw new VaultAuthError({ kind: 'lockedOutWait', waitSeconds });
        }

        let decrypted: { payload: VaultPayload; key: CryptoKey };
        try {
          decrypted = await decryptBlobWithPassword(blob, password, false);
        } catch (err) {
          if (sessionEpochRef.current !== startEpoch) {
            return null;
          }
          if (!isDecryptAuthError(err)) {
            throw new VaultAuthError({ kind: 'decryptSystemError' });
          }

          const latest = settingsRef.current;
          const nextFailed = latest.failedAttempts + 1;
          const shouldLock = nextFailed >= latest.maxFailedAttempts;
          const nextLevel = shouldLock ? latest.lockoutLevel + 1 : latest.lockoutLevel;
          const durationMs = shouldLock
            ? LOCKOUT_DURATIONS_MS[Math.min(nextLevel - 1, LOCKOUT_DURATIONS_MS.length - 1)]
            : 0;
          const nextLockoutUntil = shouldLock ? Date.now() + durationMs : null;

          const updatedSettings: SecuritySettings = {
            ...latest,
            failedAttempts: nextFailed,
            lockoutLevel: nextLevel,
            lockoutUntil: nextLockoutUntil,
          };
          await saveSecuritySettings(updatedSettings);
          updateSettingsState(updatedSettings);

          if (shouldLock) {
            throw new VaultAuthError({
              kind: 'lockedOutTriggered',
              attempts: nextFailed,
              durationMs,
            });
          }

          const remaining = Math.max(1, latest.maxFailedAttempts - nextFailed);
          throw new VaultAuthError({ kind: 'wrongWithRemaining', remaining });
        }

        if (sessionEpochRef.current !== startEpoch) {
          return null;
        }
        await clearLockoutIfNeeded();
        if (sessionEpochRef.current !== startEpoch) {
          return null;
        }
        completeUnlock(decrypted.key, blob.kdf, decrypted.payload.credentials);
        return decrypted.payload.credentials[0]?.id ?? null;
      });
    },
    [clearLockoutIfNeeded, completeUnlock, enqueueWrite, updateSettingsState]
  );

  const unlockWithBiometric = useCallback(async (): Promise<string | null> => {
    const startEpoch = sessionEpochRef.current;
    return enqueueWrite(async () => {
      if (sessionEpochRef.current !== startEpoch) {
        return null;
      }
      const blob = encryptedBlobRef.current;
      if (!blob) throw new VaultAuthError({ kind: 'noVault' });

      const cur = settingsRef.current;
      if (cur.lockoutUntil && Date.now() < cur.lockoutUntil) {
        throw new VaultAuthError({ kind: 'lockedOutBiometric' });
      }

      const bioRecord = await loadBiometricRecord();
      if (!bioRecord) {
        throw new VaultAuthError({ kind: 'noBiometricRecord' });
      }

      const prfSaltBase64 = bioRecord.mode === 'prf' ? bioRecord.prfSaltBase64 : undefined;
      const verification = await verifyPlatformBiometric(
        bioRecord.credentialId,
        tRef.current.webauthn,
        prfSaltBase64
      );
      if (!verification.verified) {
        verification.prfOutput?.fill(0);
        throw new VaultAuthError({ kind: 'biometricNotVerified' });
      }

      let unwrappedKey: CryptoKey;
      let payload: VaultPayload;
      try {
        if (bioRecord.mode === 'prf') {
          if (!verification.prfOutput) {
            throw new Error('Missing PRF output');
          }
          unwrappedKey = await unwrapVaultKeyWithPrf(
            verification.prfOutput,
            bioRecord.prfSaltBase64,
            bioRecord.wrappedKeyBase64,
            bioRecord.ivBase64
          );
        } else {
          unwrappedKey = await unwrapVaultKeyForDevice(
            bioRecord.wrappingKey,
            bioRecord.wrappedKeyBase64,
            bioRecord.ivBase64
          );
        }
        payload = await decryptVaultPayload(blob, unwrappedKey);
      } catch {
        throw new VaultAuthError({ kind: 'biometricKeyMismatch' });
      } finally {
        verification.prfOutput?.fill(0);
      }

      if (sessionEpochRef.current !== startEpoch) {
        return null;
      }
      await clearLockoutIfNeeded();
      if (sessionEpochRef.current !== startEpoch) {
        return null;
      }
      completeUnlock(unwrappedKey, blob.kdf, payload.credentials);
      return payload.credentials[0]?.id ?? null;
    });
  }, [clearLockoutIfNeeded, completeUnlock, enqueueWrite]);

  const enableBiometric = useCallback(
    async (masterPassword: string): Promise<void> => {
      const startEpoch = sessionEpochRef.current;
      await enqueueWrite(async () => {
        if (sessionEpochRef.current !== startEpoch) {
          throw new Error(tRef.current.runtime.errNoVault);
        }

        const activeKey = vaultKeyRef.current;
        const blob = encryptedBlobRef.current;
        if (!activeKey || !blob) {
          throw new Error(tRef.current.runtime.errNoVault);
        }

        // Verify master password and derive a short-lived extractable key solely to wrap
        let extractableKey: CryptoKey;
        try {
          const verified = await decryptBlobWithPassword(blob, masterPassword, true);
          extractableKey = verified.key;
        } catch {
          throw new Error(tRef.current.runtime.errCurrentPwdWrong);
        }

        if (sessionEpochRef.current !== startEpoch) {
          throw new Error(tRef.current.runtime.errNoVault);
        }

        const registration = await registerPlatformBiometric(tRef.current.webauthn);
        if (sessionEpochRef.current !== startEpoch) {
          registration.prfOutput?.fill(0);
          throw new Error(tRef.current.runtime.errNoVault);
        }

        const bioRecord = await buildWrappedBiometricRecord(registration, extractableKey);
        if (sessionEpochRef.current !== startEpoch) {
          throw new Error(tRef.current.runtime.errNoVault);
        }

        const nextSettings: SecuritySettings = {
          ...settingsRef.current,
          biometricEnabled: true,
          biometricCredentialId: registration.credentialId,
          biometricRegisteredAt: Date.now(),
        };
        await commitVaultState({
          settings: nextSettings,
          biometric: bioRecord,
        });
        updateSettingsState(nextSettings);
      });
    },
    [enqueueWrite, updateSettingsState]
  );

  const disableBiometric = useCallback(async () => {
    const startEpoch = sessionEpochRef.current;
    await enqueueWrite(async () => {
      if (sessionEpochRef.current !== startEpoch) return;
      const nextSettings: SecuritySettings = {
        ...settingsRef.current,
        biometricEnabled: false,
        biometricCredentialId: null,
        biometricRegisteredAt: null,
      };
      await commitVaultState({
        settings: nextSettings,
        biometric: null,
      });
      updateSettingsState(nextSettings);
    });
  }, [enqueueWrite, updateSettingsState]);

  const updateSettings = useCallback(
    async (partial: Partial<SecuritySettings>) => {
      const startEpoch = sessionEpochRef.current;
      await enqueueWrite(async () => {
        if (sessionEpochRef.current !== startEpoch) return;
        const next = { ...settingsRef.current, ...partial };
        await saveSecuritySettings(next);
        updateSettingsState(next);
        if (sessionEpochRef.current === startEpoch) {
          onToastRef.current(tRef.current.runtime.settingsUpdatedToast);
        }
      });
    },
    [enqueueWrite, updateSettingsState]
  );

  const changeMasterPassword = useCallback(
    async (currentPassword: string, newPassword: string) => {
      const startEpoch = sessionEpochRef.current;
      await enqueueWrite(async () => {
        if (sessionEpochRef.current !== startEpoch) {
          throw new Error(tRef.current.runtime.errNoVault);
        }
        const blob = encryptedBlobRef.current;
        if (!blob) throw new Error(tRef.current.runtime.errNoVault);
        try {
          await decryptBlobWithPassword(blob, currentPassword, false);
        } catch {
          throw new Error(tRef.current.runtime.errCurrentPwdWrong);
        }

        if (sessionEpochRef.current !== startEpoch) {
          throw new Error(tRef.current.runtime.errNoVault);
        }

        const cur = settingsRef.current;
        const needsBiometricRewrap = Boolean(cur.biometricEnabled && cur.biometricCredentialId);
        const newKdf = createArgon2idKdfConfig();

        let newKey: CryptoKey;
        let extractableNewKey: CryptoKey | undefined;
        if (needsBiometricRewrap) {
          const derived = await deriveVaultKeyPair(newPassword, newKdf);
          newKey = derived.key;
          extractableNewKey = derived.extractableKey;
        } else {
          newKey = await deriveVaultKey(newPassword, newKdf, undefined, false);
        }

        if (sessionEpochRef.current !== startEpoch) {
          throw new Error(tRef.current.runtime.errNoVault);
        }

        if (needsBiometricRewrap && cur.biometricCredentialId && extractableNewKey) {
          const existingBio = await loadBiometricRecord();
          if (sessionEpochRef.current !== startEpoch) {
            throw new Error(tRef.current.runtime.errNoVault);
          }

          if (existingBio?.mode !== 'prf') {
            // Device-key mode needs no interactive prompt: commit vault + re-wrapped key atomically
            const deviceBioRecord = await buildWrappedBiometricRecord(
              { credentialId: cur.biometricCredentialId },
              extractableNewKey
            );
            const nextList = credentialsRef.current;
            const newBlob = await encryptVaultPayload(
              { credentials: nextList, updatedAt: Date.now() },
              newKey,
              newKdf
            );
            if (sessionEpochRef.current !== startEpoch) {
              throw new Error(tRef.current.runtime.errNoVault);
            }
            await commitVaultState({ blob: newBlob, biometric: deviceBioRecord });
            updateBlobState(newBlob);
            if (sessionEpochRef.current !== startEpoch) {
              throw new Error(tRef.current.runtime.errNoVault);
            }
            vaultKeyRef.current = newKey;
            vaultKdfRef.current = newKdf;
            updateCredentialsState(nextList);
            return;
          }

          // PRF mode: save re-encrypted vault first, then re-wrap with authenticator PRF
          await persistCredentialsNow(credentialsRef.current, newKey, newKdf, startEpoch);
          vaultKeyRef.current = newKey;
          vaultKdfRef.current = newKdf;

          let prfRewrapped = false;
          try {
            const verification = await verifyPlatformBiometric(
              existingBio.credentialId,
              tRef.current.webauthn,
              existingBio.prfSaltBase64
            );
            if (verification.verified && verification.prfOutput) {
              const prfRecord = await buildWrappedBiometricRecord(
                {
                  credentialId: existingBio.credentialId,
                  prfOutput: verification.prfOutput,
                  prfSaltBase64: existingBio.prfSaltBase64,
                },
                extractableNewKey
              );
              await saveBiometricRecord(prfRecord);
              prfRewrapped = true;
            } else {
              verification.prfOutput?.fill(0);
            }
          } catch {
            // Fall through to atomically clearing stale PRF binding below
          }

          if (!prfRewrapped) {
            const disabledBioSettings: SecuritySettings = {
              ...settingsRef.current,
              biometricEnabled: false,
              biometricCredentialId: null,
              biometricRegisteredAt: null,
            };
            await commitVaultState({
              settings: disabledBioSettings,
              biometric: null,
            });
            updateSettingsState(disabledBioSettings);
          }
          return;
        }

        await persistCredentialsNow(credentialsRef.current, newKey, newKdf, startEpoch);
        vaultKeyRef.current = newKey;
        vaultKdfRef.current = newKdf;
      });
    },
    [
      enqueueWrite,
      persistCredentialsNow,
      updateBlobState,
      updateCredentialsState,
      updateSettingsState,
    ]
  );

  const resetVault = useCallback(async () => {
    sessionEpochRef.current += 1;
    await enqueueWrite(async () => {
      sessionEpochRef.current += 1;
      await clearAllVaultStorage();
      updateBlobState(null);
      vaultKeyRef.current = null;
      vaultKdfRef.current = null;
      updateCredentialsState([]);
      updateSettingsState(DEFAULT_SECURITY_SETTINGS);
      setStage('onboarding');
      onResetRef.current?.();
    });
  }, [enqueueWrite, updateBlobState, updateCredentialsState, updateSettingsState]);

  const saveCredential = useCallback(
    async (data: CredentialInput): Promise<string> => {
      const startEpoch = sessionEpochRef.current;
      return enqueueWrite(async () => {
        if (sessionEpochRef.current !== startEpoch) {
          throw new Error(tRef.current.runtime.errNoVault);
        }

        const now = Date.now();
        const currentList = credentialsRef.current;
        let nextList: VaultCredential[];
        let focusId: string;

        if (data.id) {
          focusId = data.id;
          nextList = currentList.map((item) =>
            item.id === data.id
              ? {
                  ...item,
                  title: data.title,
                  username: data.username,
                  password: data.password,
                  url: data.url,
                  category: data.category,
                  notes: data.notes,
                  favorite: data.favorite,
                  updatedAt: now,
                }
              : item
          );
        } else {
          focusId = crypto.randomUUID();
          const created: VaultCredential = {
            id: focusId,
            title: data.title,
            username: data.username,
            password: data.password,
            url: data.url,
            category: data.category,
            notes: data.notes,
            favorite: data.favorite,
            createdAt: now,
            updatedAt: now,
          };
          nextList = [created, ...currentList];
        }

        await persistCredentialsNow(nextList, undefined, undefined, startEpoch);
        onToastRef.current(
          data.id ? tRef.current.runtime.credUpdatedToast : tRef.current.runtime.credCreatedToast
        );
        return focusId;
      });
    },
    [enqueueWrite, persistCredentialsNow]
  );

  const deleteCredential = useCallback(
    async (id: string): Promise<string | null> => {
      const startEpoch = sessionEpochRef.current;
      return enqueueWrite(async () => {
        if (sessionEpochRef.current !== startEpoch) {
          throw new Error(tRef.current.runtime.errNoVault);
        }
        const nextList = credentialsRef.current.filter((c) => c.id !== id);
        await persistCredentialsNow(nextList, undefined, undefined, startEpoch);
        onToastRef.current(tRef.current.runtime.credDeletedToast);
        return nextList[0]?.id ?? null;
      });
    },
    [enqueueWrite, persistCredentialsNow]
  );

  const toggleFavorite = useCallback(
    async (id: string) => {
      const startEpoch = sessionEpochRef.current;
      await enqueueWrite(async () => {
        if (sessionEpochRef.current !== startEpoch) return;
        const nextList = credentialsRef.current.map((c) =>
          c.id === id ? { ...c, favorite: !c.favorite, updatedAt: Date.now() } : c
        );
        await persistCredentialsNow(nextList, undefined, undefined, startEpoch);
      });
    },
    [enqueueWrite, persistCredentialsNow]
  );

  const markBackupCompleted = useCallback(async () => {
    const startEpoch = sessionEpochRef.current;
    await enqueueWrite(async () => {
      if (sessionEpochRef.current !== startEpoch) return;
      const next = { ...settingsRef.current, lastBackupAt: Date.now() };
      await saveSecuritySettings(next);
      updateSettingsState(next);
    });
  }, [enqueueWrite, updateSettingsState]);

  const importCredentials = useCallback(
    async (
      incoming: VaultCredential[],
      mode: 'merge' | 'replace'
    ): Promise<{ added: number; updated: number; firstId: string | null }> => {
      const startEpoch = sessionEpochRef.current;
      return enqueueWrite(async () => {
        if (sessionEpochRef.current !== startEpoch) {
          throw new Error(tRef.current.runtime.errNoVault);
        }
        if (mode === 'replace') {
          await persistCredentialsNow(incoming, undefined, undefined, startEpoch);
          return { added: incoming.length, updated: 0, firstId: incoming[0]?.id ?? null };
        }

        const byId = new Map<string, VaultCredential>(
          credentialsRef.current.map((c) => [c.id, c])
        );
        let added = 0;
        let updated = 0;

        for (const item of incoming) {
          const existing = byId.get(item.id);
          if (!existing) {
            byId.set(item.id, item);
            added++;
          } else if (item.updatedAt > existing.updatedAt) {
            byId.set(item.id, item);
            updated++;
          }
        }

        const merged = Array.from(byId.values()).sort((a, b) => b.updatedAt - a.updatedAt);
        await persistCredentialsNow(merged, undefined, undefined, startEpoch);
        return { added, updated, firstId: merged[0]?.id ?? null };
      });
    },
    [enqueueWrite, persistCredentialsNow]
  );

  return {
    stage,
    encryptedBlob,
    settings,
    biometricSupport,
    lockReason,
    credentials,
    retryBoot,
    lockVault,
    createVault,
    restoreVault,
    unlockWithPassword,
    unlockWithBiometric,
    enableBiometric,
    disableBiometric,
    updateSettings,
    changeMasterPassword,
    resetVault,
    saveCredential,
    deleteCredential,
    toggleFavorite,
    markBackupCompleted,
    importCredentials,
  };
}
