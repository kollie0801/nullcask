import { argon2id } from 'hash-wasm';

export interface Argon2idWorkerRequest {
  id: number;
  passwordBytes: Uint8Array;
  saltBytes: Uint8Array;
  memoryKiB: number;
  iterations: number;
  parallelism: number;
  hashLength: number;
}

export interface Argon2idWorkerResponse {
  id: number;
  keyBuffer?: ArrayBuffer;
  error?: string;
}

self.onmessage = async (event: MessageEvent<Argon2idWorkerRequest>) => {
  const { id, passwordBytes, saltBytes, memoryKiB, iterations, parallelism, hashLength } =
    event.data;

  try {
    const derived = await argon2id({
      password: passwordBytes,
      salt: saltBytes,
      memorySize: memoryKiB,
      iterations,
      parallelism,
      hashLength,
      outputType: 'binary',
    });

    const keyCopy = new Uint8Array(derived.byteLength);
    keyCopy.set(derived);
    derived.fill(0);

    const response: Argon2idWorkerResponse = { id, keyBuffer: keyCopy.buffer };
    self.postMessage(response, { transfer: [keyCopy.buffer] });
  } catch (err) {
    const response: Argon2idWorkerResponse = {
      id,
      error: err instanceof Error ? err.message : 'Argon2id key derivation failed',
    };
    self.postMessage(response);
  } finally {
    passwordBytes.fill(0);
    saltBytes.fill(0);
  }
};
