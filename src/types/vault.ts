export type CredentialCategory = 'finance' | 'social' | 'work' | 'shopping' | 'other';

export interface VaultCredential {
  id: string;
  title: string;
  username: string;
  password: string;
  url: string;
  category: CredentialCategory;
  notes: string;
  favorite: boolean;
  createdAt: number;
  updatedAt: number;
}

export interface CredentialInput {
  id?: string;
  title: string;
  username: string;
  password: string;
  url: string;
  category: CredentialCategory;
  notes: string;
  favorite: boolean;
}

export interface VaultPayload {
  credentials: VaultCredential[];
  updatedAt: number;
}

export interface Argon2idKdfConfig {
  algorithm: 'Argon2id';
  version: 19;
  memoryKiB: number;
  iterations: number;
  parallelism: number;
  salt: string;
}

export interface EncryptedVaultBlob {
  app: 'nullcask';
  version: 3;
  kdf: Argon2idKdfConfig;
  cipher: {
    algorithm: 'AES-GCM';
    iv: string;
  };
  ciphertext: string;
  updatedAt: number;
  itemCount: number;
}

export type AutoLockMinutes = 1 | 3 | 5 | 15;
export type ClipboardClearSeconds = 15 | 30 | 60;
export type MaxFailedAttempts = 3 | 5 | 10;

export interface SecuritySettings {
  autoLockMinutes: AutoLockMinutes;
  lockOnTabHide: boolean;
  clipboardClearSeconds: ClipboardClearSeconds;
  maxFailedAttempts: MaxFailedAttempts;
  failedAttempts: number;
  lockoutLevel: number;
  lockoutUntil: number | null;
  biometricEnabled: boolean;
  biometricCredentialId: string | null;
  biometricRegisteredAt: number | null;
  lastBackupAt: number | null;
}

export type LockReason = 'initial' | 'manual' | 'idle' | 'tab-hidden' | null;

export type ActiveTab = 'vault' | 'backup' | 'security';

export const BACKUP_FILE_ACCEPT = '.npvault,.json,application/json';

export const DEFAULT_SECURITY_SETTINGS: SecuritySettings = {
  autoLockMinutes: 5,
  lockOnTabHide: false,
  clipboardClearSeconds: 30,
  maxFailedAttempts: 5,
  failedAttempts: 0,
  lockoutLevel: 0,
  lockoutUntil: null,
  biometricEnabled: false,
  biometricCredentialId: null,
  biometricRegisteredAt: null,
  lastBackupAt: null,
};

export const CATEGORY_META: Record<
  CredentialCategory,
  { accentText: string; surfaceBg: string }
> = {
  finance: {
    accentText: 'text-emerald-400',
    surfaceBg: 'bg-emerald-500/12',
  },
  social: {
    accentText: 'text-sky-400',
    surfaceBg: 'bg-sky-500/12',
  },
  work: {
    accentText: 'text-indigo-400',
    surfaceBg: 'bg-indigo-500/12',
  },
  shopping: {
    accentText: 'text-amber-400',
    surfaceBg: 'bg-amber-500/12',
  },
  other: {
    accentText: 'text-slate-300',
    surfaceBg: 'bg-slate-500/15',
  },
};

export const ALL_CATEGORIES: CredentialCategory[] = [
  'finance',
  'social',
  'work',
  'shopping',
  'other',
];
