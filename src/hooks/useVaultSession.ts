import { useCallback, useEffect, useRef, useState } from 'react';
import type { Translations } from '../i18n/types';
import {
  decryptBlobWithPassword,
  decryptVaultPayload,
  deriveVaultKey,
  encryptVaultPayload,
  generateSaltBase64,
  generateStrongPassword,
  PBKDF2_ITERATIONS,
  unwrapVaultKeyForDevice,
  unwrapVaultKeyWithPrf,
  wrapVaultKeyForDevice,
  wrapVaultKeyWithPrf,
} from '../lib/crypto';
import {
  clearAllVaultStorage,
  clearBiometricRecord,
  loadBiometricRecord,
  loadEncryptedVault,
  loadSecuritySettings,
  saveBiometricRecord,
  saveEncryptedVault,
  saveSecuritySettings,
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
  type CredentialInput,
  type EncryptedVaultBlob,
  type LockReason,
  type SecuritySettings,
  type VaultCredential,
  type VaultPayload,
} from '../types/vault';

type AppStage = 'booting' | 'onboarding' | 'locked' | 'unlocked';

export type VaultAuthErrorDescriptor =
  | { kind: 'noVault' }
  | { kind: 'lockedOutWait'; waitSeconds: number }
  | { kind: 'lockedOutTriggered'; attempts: number; durationMs: number }
  | { kind: 'wrongWithRemaining'; remaining: number }
  | { kind: 'lockedOutBiometric' }
  | { kind: 'noBiometricRecord' }
  | { kind: 'biometricNotVerified' }
  | { kind: 'biometricKeyMismatch' };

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
      username: 'dev.nullpass@example.com',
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
  const vaultSaltRef = useRef<string | null>(null);
  const vaultIterationsRef = useRef<number | null>(null);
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

  useEffect(() => {
    let mounted = true;
    const boot = async () => {
      try {
        const [blob, savedSettings, bioStatus] = await Promise.all([
          loadEncryptedVault(),
          loadSecuritySettings(),
          checkBiometricSupport(),
        ]);
        if (!mounted) return;
        setBiometricSupport(bioStatus);
        updateSettingsState(savedSettings);
        if (blob) {
          updateBlobState(blob);
          setStage('locked');
          setLockReason('initial');
        } else {
          setStage('onboarding');
        }
      } catch {
        if (mounted) setStage('onboarding');
      }
    };
    void boot();
    return () => {
      mounted = false;
    };
  }, [updateBlobState, updateSettingsState]);

  const persistCredentialsNow = useCallback(
    async (
      nextList: VaultCredential[],
      keyOverride?: CryptoKey,
      saltOverride?: string,
      iterationsOverride?: number,
      expectedEpoch?: number
    ): Promise<EncryptedVaultBlob> => {
      const activeKey = keyOverride ?? vaultKeyRef.current;
      const activeSalt = saltOverride ?? vaultSaltRef.current;
      const activeIterations = iterationsOverride ?? vaultIterationsRef.current;
      if (!activeKey || !activeSalt || !activeIterations) {
        throw new Error(tRef.current.runtime.errNoVault);
      }
      if (expectedEpoch !== undefined && sessionEpochRef.current !== expectedEpoch) {
        throw new Error(tRef.current.runtime.errNoVault);
      }

      const updatedAt = Date.now();
      const blob = await encryptVaultPayload(
        { credentials: nextList, updatedAt },
        activeKey,
        activeSalt,
        activeIterations
      );

      if (expectedEpoch !== undefined && sessionEpochRef.current !== expectedEpoch) {
        throw new Error(tRef.current.runtime.errNoVault);
      }

      await saveEncryptedVault(blob);

      if (expectedEpoch !== undefined && sessionEpochRef.current !== expectedEpoch) {
        throw new Error(tRef.current.runtime.errNoVault);
      }

      updateBlobState(blob);
      updateCredentialsState(nextList);
      return blob;
    },
    [updateBlobState, updateCredentialsState]
  );

  const persistWrappedBiometricKey = useCallback(
    async (
      registration: BiometricRegistrationResult,
      extractableKey: CryptoKey,
      expectedEpoch?: number
    ): Promise<boolean> => {
      if (registration.prfOutput && registration.prfSaltBase64) {
        const wrapped = await wrapVaultKeyWithPrf(
          extractableKey,
          registration.prfOutput,
          registration.prfSaltBase64
        );
        if (expectedEpoch !== undefined && sessionEpochRef.current !== expectedEpoch) {
          return false;
        }
        await saveBiometricRecord({
          mode: 'prf',
          credentialId: registration.credentialId,
          prfSaltBase64: registration.prfSaltBase64,
          wrappedKeyBase64: wrapped.wrappedKeyBase64,
          ivBase64: wrapped.ivBase64,
          createdAt: Date.now(),
        });
        return true;
      }

      const wrapped = await wrapVaultKeyForDevice(extractableKey);
      if (expectedEpoch !== undefined && sessionEpochRef.current !== expectedEpoch) {
        return false;
      }
      await saveBiometricRecord({
        mode: 'device-key',
        credentialId: registration.credentialId,
        wrappingKey: wrapped.wrappingKey,
        wrappedKeyBase64: wrapped.wrappedKeyBase64,
        ivBase64: wrapped.ivBase64,
        createdAt: Date.now(),
      });
      return true;
    },
    []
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
    (
      key: CryptoKey,
      salt: string,
      iterations: number,
      loadedCredentials: VaultCredential[]
    ) => {
      vaultKeyRef.current = key;
      vaultSaltRef.current = salt;
      vaultIterationsRef.current = iterations;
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
      vaultSaltRef.current = null;
      vaultIterationsRef.current = null;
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
        const salt = generateSaltBase64();
        const iterations = PBKDF2_ITERATIONS;
        const key = await deriveVaultKey(masterPassword, salt, iterations, false);
        const initialCredentials = seedSamples
          ? buildSampleCredentials(tRef.current.runtime.samples)
          : [];

        await persistCredentialsNow(initialCredentials, key, salt, iterations, startEpoch);

        let nextSettings: SecuritySettings = { ...DEFAULT_SECURITY_SETTINGS };
        if (enableBiometric) {
          try {
            const registration = await registerPlatformBiometric(tRef.current.webauthn);
            if (sessionEpochRef.current === startEpoch) {
              // Derive a short-lived extractable key solely to wrap for biometric storage
              const extractableKey = await deriveVaultKey(masterPassword, salt, iterations, true);
              const saved = await persistWrappedBiometricKey(
                registration,
                extractableKey,
                startEpoch
              );
              if (saved) {
                nextSettings = {
                  ...nextSettings,
                  biometricEnabled: true,
                  biometricCredentialId: registration.credentialId,
                  biometricRegisteredAt: Date.now(),
                };
              }
            }
          } catch {
            // Non-fatal: vault is already created; biometric can be enabled in Security Settings
          }
        }

        if (sessionEpochRef.current !== startEpoch) {
          return null;
        }

        await saveSecuritySettings(nextSettings);
        updateSettingsState(nextSettings);
        completeUnlock(key, salt, iterations, initialCredentials);
        onToastRef.current(tRef.current.runtime.vaultCreatedToast);
        return initialCredentials[0]?.id ?? null;
      });
    },
    [
      completeUnlock,
      enqueueWrite,
      persistCredentialsNow,
      persistWrappedBiometricKey,
      updateSettingsState,
    ]
  );

  const restoreVault = useCallback(
    async (
      blob: EncryptedVaultBlob,
      restoredCredentials: VaultCredential[],
      key: CryptoKey
    ): Promise<string | null> => {
      return enqueueWrite(async () => {
        await clearBiometricRecord();
        await saveEncryptedVault(blob);
        const resetSettings: SecuritySettings = {
          ...settingsRef.current,
          failedAttempts: 0,
          lockoutLevel: 0,
          lockoutUntil: null,
          biometricEnabled: false,
          biometricCredentialId: null,
          biometricRegisteredAt: null,
        };
        await saveSecuritySettings(resetSettings);
        updateSettingsState(resetSettings);
        updateBlobState(blob);
        completeUnlock(key, blob.kdf.salt, blob.kdf.iterations, restoredCredentials);
        onToastRef.current(tRef.current.runtime.restoredToast(restoredCredentials.length));
        return restoredCredentials[0]?.id ?? null;
      });
    },
    [completeUnlock, enqueueWrite, updateBlobState, updateSettingsState]
  );

  const unlockWithPassword = useCallback(
    async (password: string): Promise<string | null> => {
      return enqueueWrite(async () => {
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
        } catch {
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

        await clearLockoutIfNeeded();
        completeUnlock(
          decrypted.key,
          blob.kdf.salt,
          blob.kdf.iterations,
          decrypted.payload.credentials
        );
        return decrypted.payload.credentials[0]?.id ?? null;
      });
    },
    [clearLockoutIfNeeded, completeUnlock, enqueueWrite, updateSettingsState]
  );

  const unlockWithBiometric = useCallback(async (): Promise<string | null> => {
    return enqueueWrite(async () => {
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
      }

      await clearLockoutIfNeeded();
      completeUnlock(unwrappedKey, blob.kdf.salt, blob.kdf.iterations, payload.credentials);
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
          throw new Error(tRef.current.runtime.errNoVault);
        }

        const saved = await persistWrappedBiometricKey(registration, extractableKey, startEpoch);
        if (!saved || sessionEpochRef.current !== startEpoch) {
          throw new Error(tRef.current.runtime.errNoVault);
        }

        const nextSettings: SecuritySettings = {
          ...settingsRef.current,
          biometricEnabled: true,
          biometricCredentialId: registration.credentialId,
          biometricRegisteredAt: Date.now(),
        };
        await saveSecuritySettings(nextSettings);
        if (sessionEpochRef.current !== startEpoch) {
          return;
        }
        updateSettingsState(nextSettings);
      });
    },
    [enqueueWrite, persistWrappedBiometricKey, updateSettingsState]
  );

  const disableBiometric = useCallback(async () => {
    const startEpoch = sessionEpochRef.current;
    await enqueueWrite(async () => {
      if (sessionEpochRef.current !== startEpoch) return;
      await clearBiometricRecord();
      if (sessionEpochRef.current !== startEpoch) return;
      const nextSettings: SecuritySettings = {
        ...settingsRef.current,
        biometricEnabled: false,
        biometricCredentialId: null,
        biometricRegisteredAt: null,
      };
      await saveSecuritySettings(nextSettings);
      if (sessionEpochRef.current !== startEpoch) return;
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
        if (sessionEpochRef.current !== startEpoch) return;
        updateSettingsState(next);
        onToastRef.current(tRef.current.runtime.settingsUpdatedToast);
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

        const newSalt = generateSaltBase64();
        const newIterations = PBKDF2_ITERATIONS;
        const newKey = await deriveVaultKey(newPassword, newSalt, newIterations, false);

        if (sessionEpochRef.current !== startEpoch) {
          throw new Error(tRef.current.runtime.errNoVault);
        }

        await persistCredentialsNow(
          credentialsRef.current,
          newKey,
          newSalt,
          newIterations,
          startEpoch
        );

        vaultKeyRef.current = newKey;
        vaultSaltRef.current = newSalt;
        vaultIterationsRef.current = newIterations;

        const cur = settingsRef.current;
        if (cur.biometricEnabled && cur.biometricCredentialId) {
          const existingBio = await loadBiometricRecord();
          if (sessionEpochRef.current !== startEpoch) return;

          const extractableNewKey = await deriveVaultKey(
            newPassword,
            newSalt,
            newIterations,
            true
          );

          if (existingBio?.mode === 'prf') {
            try {
              const verification = await verifyPlatformBiometric(
                existingBio.credentialId,
                tRef.current.webauthn,
                existingBio.prfSaltBase64
              );
              if (
                sessionEpochRef.current === startEpoch &&
                verification.verified &&
                verification.prfOutput
              ) {
                await persistWrappedBiometricKey(
                  {
                    credentialId: existingBio.credentialId,
                    prfOutput: verification.prfOutput,
                    prfSaltBase64: existingBio.prfSaltBase64,
                  },
                  extractableNewKey,
                  startEpoch
                );
                return;
              }
            } catch {
              // Fall through to clearing stale PRF binding below
            }

            if (sessionEpochRef.current !== startEpoch) return;
            await clearBiometricRecord();
            const disabledBioSettings: SecuritySettings = {
              ...settingsRef.current,
              biometricEnabled: false,
              biometricCredentialId: null,
              biometricRegisteredAt: null,
            };
            await saveSecuritySettings(disabledBioSettings);
            if (sessionEpochRef.current === startEpoch) {
              updateSettingsState(disabledBioSettings);
            }
          } else {
            await persistWrappedBiometricKey(
              { credentialId: cur.biometricCredentialId },
              extractableNewKey,
              startEpoch
            );
          }
        }
      });
    },
    [enqueueWrite, persistCredentialsNow, persistWrappedBiometricKey, updateSettingsState]
  );

  const resetVault = useCallback(async () => {
    sessionEpochRef.current += 1;
    await enqueueWrite(async () => {
      sessionEpochRef.current += 1;
      await clearAllVaultStorage();
      updateBlobState(null);
      vaultKeyRef.current = null;
      vaultSaltRef.current = null;
      vaultIterationsRef.current = null;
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

        await persistCredentialsNow(nextList, undefined, undefined, undefined, startEpoch);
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
        await persistCredentialsNow(nextList, undefined, undefined, undefined, startEpoch);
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
        await persistCredentialsNow(nextList, undefined, undefined, undefined, startEpoch);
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
      if (sessionEpochRef.current !== startEpoch) return;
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
          await persistCredentialsNow(incoming, undefined, undefined, undefined, startEpoch);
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
        await persistCredentialsNow(merged, undefined, undefined, undefined, startEpoch);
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
