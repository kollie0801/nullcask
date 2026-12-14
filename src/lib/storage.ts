import {
  DEFAULT_SECURITY_SETTINGS,
  type EncryptedVaultBlob,
  type SecuritySettings,
} from '../types/vault';

const DB_NAME = 'nullpass_vault_db';
const DB_VERSION = 1;
const STORE_VAULT = 'vault';
const STORE_META = 'meta';
const STORE_BIOMETRIC = 'biometric';

export interface PrfBiometricKeyRecord {
  mode: 'prf';
  credentialId: string;
  prfSaltBase64: string;
  wrappedKeyBase64: string;
  ivBase64: string;
  createdAt: number;
}

export interface DeviceBiometricKeyRecord {
  mode?: 'device-key';
  credentialId: string;
  wrappingKey: CryptoKey;
  wrappedKeyBase64: string;
  ivBase64: string;
  createdAt: number;
}

export type BiometricKeyRecord = PrfBiometricKeyRecord | DeviceBiometricKeyRecord;

let cachedDbPromise: Promise<IDBDatabase> | null = null;

function openVaultDB(): Promise<IDBDatabase> {
  if (cachedDbPromise) {
    return cachedDbPromise;
  }

  cachedDbPromise = new Promise<IDBDatabase>((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(STORE_VAULT)) {
        db.createObjectStore(STORE_VAULT);
      }
      if (!db.objectStoreNames.contains(STORE_META)) {
        db.createObjectStore(STORE_META);
      }
      if (!db.objectStoreNames.contains(STORE_BIOMETRIC)) {
        db.createObjectStore(STORE_BIOMETRIC);
      }
    };
    request.onsuccess = () => {
      const db = request.result;
      db.onclose = () => {
        cachedDbPromise = null;
      };
      db.onversionchange = () => {
        db.close();
        cachedDbPromise = null;
      };
      resolve(db);
    };
    request.onerror = () => {
      cachedDbPromise = null;
      reject(request.error ?? new Error('Unable to open local encrypted database'));
    };
  });

  return cachedDbPromise;
}

async function idbGet<T>(storeName: string, key: string): Promise<T | null> {
  const db = await openVaultDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, 'readonly');
    const req = tx.objectStore(storeName).get(key);
    req.onsuccess = () => resolve((req.result as T | undefined) ?? null);
    req.onerror = () => reject(req.error);
  });
}

async function idbPut<T>(storeName: string, key: string, value: T): Promise<void> {
  const db = await openVaultDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, 'readwrite');
    tx.objectStore(storeName).put(value, key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
    tx.onabort = () => reject(tx.error ?? new Error('IndexedDB transaction aborted'));
  });
}

async function idbDelete(storeName: string, key: string): Promise<void> {
  const db = await openVaultDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, 'readwrite');
    tx.objectStore(storeName).delete(key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
    tx.onabort = () => reject(tx.error ?? new Error('IndexedDB transaction aborted'));
  });
}

export async function loadEncryptedVault(): Promise<EncryptedVaultBlob | null> {
  return idbGet<EncryptedVaultBlob>(STORE_VAULT, 'primary');
}

export async function saveEncryptedVault(blob: EncryptedVaultBlob): Promise<void> {
  await idbPut(STORE_VAULT, 'primary', blob);
}

export async function loadSecuritySettings(): Promise<SecuritySettings> {
  const saved = await idbGet<Partial<SecuritySettings>>(STORE_META, 'settings');
  return { ...DEFAULT_SECURITY_SETTINGS, ...(saved ?? {}) };
}

export async function saveSecuritySettings(settings: SecuritySettings): Promise<void> {
  await idbPut(STORE_META, 'settings', settings);
}

export async function saveBiometricRecord(record: BiometricKeyRecord): Promise<void> {
  await idbPut(STORE_BIOMETRIC, 'binding', record);
}

export async function loadBiometricRecord(): Promise<BiometricKeyRecord | null> {
  return idbGet<BiometricKeyRecord>(STORE_BIOMETRIC, 'binding');
}

export async function clearBiometricRecord(): Promise<void> {
  await idbDelete(STORE_BIOMETRIC, 'binding');
}

export async function clearAllVaultStorage(): Promise<void> {
  const db = await openVaultDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction([STORE_VAULT, STORE_META, STORE_BIOMETRIC], 'readwrite');
    tx.objectStore(STORE_VAULT).clear();
    tx.objectStore(STORE_META).clear();
    tx.objectStore(STORE_BIOMETRIC).clear();
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
    tx.onabort = () => reject(tx.error ?? new Error('IndexedDB transaction aborted'));
  });
}
