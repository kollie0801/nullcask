import {
  DEFAULT_SECURITY_SETTINGS,
  type EncryptedVaultBlob,
  type SecuritySettings,
} from '../types/vault';

const DB_NAME = 'nullcask_vault_db';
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
    request.onblocked = () => {
      cachedDbPromise = null;
      reject(new Error('Local encrypted database is blocked by another open tab'));
    };
  });

  return cachedDbPromise;
}

function isInvalidStateError(err: unknown): boolean {
  return (
    (err instanceof DOMException && err.name === 'InvalidStateError') ||
    (typeof err === 'object' &&
      err !== null &&
      'name' in err &&
      (err as { name?: unknown }).name === 'InvalidStateError')
  );
}

function awaitTxComplete(tx: IDBTransaction): Promise<void> {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new Error('IndexedDB transaction failed'));
    tx.onabort = () => reject(tx.error ?? new Error('IndexedDB transaction aborted'));
  });
}

async function withTx<T>(
  storeNames: string | string[],
  mode: IDBTransactionMode,
  run: (tx: IDBTransaction) => Promise<T>
): Promise<T> {
  for (let attempt = 0; attempt < 2; attempt++) {
    const db = await openVaultDB();
    let tx: IDBTransaction;
    try {
      tx = db.transaction(storeNames, mode);
    } catch (err) {
      if (attempt === 0 && isInvalidStateError(err)) {
        cachedDbPromise = null;
        continue;
      }
      throw err;
    }

    try {
      return await run(tx);
    } catch (err) {
      if (attempt === 0 && isInvalidStateError(err)) {
        cachedDbPromise = null;
        continue;
      }
      throw err;
    }
  }
  throw new Error('Unable to execute IndexedDB transaction');
}

async function idbGet<T>(storeName: string, key: string): Promise<T | null> {
  return withTx(storeName, 'readonly', (tx) => {
    return new Promise<T | null>((resolve, reject) => {
      let settled = false;
      const finishResolve = (value: T | null) => {
        if (settled) return;
        settled = true;
        resolve(value);
      };
      const finishReject = (err: unknown) => {
        if (settled) return;
        settled = true;
        reject(err);
      };
      const req = tx.objectStore(storeName).get(key);
      req.onsuccess = () => finishResolve((req.result as T | undefined) ?? null);
      req.onerror = () => finishReject(req.error ?? new Error('IndexedDB read failed'));
      tx.onerror = () => finishReject(tx.error ?? new Error('IndexedDB transaction failed'));
      tx.onabort = () => finishReject(tx.error ?? new Error('IndexedDB transaction aborted'));
    });
  });
}

async function idbPut<T>(storeName: string, key: string, value: T): Promise<void> {
  await withTx(storeName, 'readwrite', (tx) => {
    tx.objectStore(storeName).put(value, key);
    return awaitTxComplete(tx);
  });
}

async function idbDelete(storeName: string, key: string): Promise<void> {
  await withTx(storeName, 'readwrite', (tx) => {
    tx.objectStore(storeName).delete(key);
    return awaitTxComplete(tx);
  });
}

export interface VaultStateCommit {
  blob?: EncryptedVaultBlob;
  settings?: SecuritySettings;
  /** Save a biometric binding, pass `null` to delete it, or omit to leave untouched. */
  biometric?: BiometricKeyRecord | null;
}

export async function commitVaultState(commit: VaultStateCommit): Promise<void> {
  const stores: string[] = [];
  if (commit.blob !== undefined) stores.push(STORE_VAULT);
  if (commit.settings !== undefined) stores.push(STORE_META);
  if (commit.biometric !== undefined) stores.push(STORE_BIOMETRIC);
  if (stores.length === 0) return;

  await withTx(stores, 'readwrite', (tx) => {
    if (commit.blob !== undefined) {
      tx.objectStore(STORE_VAULT).put(commit.blob, 'primary');
    }
    if (commit.settings !== undefined) {
      tx.objectStore(STORE_META).put(commit.settings, 'settings');
    }
    if (commit.biometric === null) {
      tx.objectStore(STORE_BIOMETRIC).delete('binding');
    } else if (commit.biometric !== undefined) {
      tx.objectStore(STORE_BIOMETRIC).put(commit.biometric, 'binding');
    }
    return awaitTxComplete(tx);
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
  await withTx([STORE_VAULT, STORE_META, STORE_BIOMETRIC], 'readwrite', (tx) => {
    tx.objectStore(STORE_VAULT).clear();
    tx.objectStore(STORE_META).clear();
    tx.objectStore(STORE_BIOMETRIC).clear();
    return awaitTxComplete(tx);
  });
}
