// File fingerprints computed in the browser (the file never leaves the device).
import { sha256 } from '@noble/hashes/sha2.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { bytesToHex } from '@noble/hashes/utils.js';

export type Digest = { sha3_256: string; sha256: string; size: number };

export async function digestBlob(blob: Blob, onProgress?: (fraction: number) => void): Promise<Digest> {
  const h3 = sha3_256.create();
  const h2 = sha256.create();
  const reader = blob.stream().getReader();
  let done = 0;
  for (;;) {
    const { value, done: end } = await reader.read();
    if (end) break;
    h3.update(value);
    h2.update(value);
    done += value.length;
    onProgress?.(blob.size ? done / blob.size : 1);
  }
  return { sha3_256: bytesToHex(h3.digest()), sha256: bytesToHex(h2.digest()), size: done };
}

export const sameDigest = (a: Digest, b: Digest) => a.sha3_256 === b.sha3_256 && a.sha256 === b.sha256 && a.size === b.size;

export const short = (hex: string, n = 12) => (hex ? `${hex.slice(0, n)}…` : '');
