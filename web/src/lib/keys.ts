// Each person's ML-DSA-65 key is made in the browser and stored encrypted with
// their password (PBKDF2-SHA256 + AES-GCM). Unlocked, it stays in this tab only;
// the server only sees the public key.
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { b64decode, b64encode, bytesEqual, canonical, utf8 } from './canonical';

export const HANDLER_CONTEXT = utf8('PQ-CoC/v1/handler-consent');
const KDF_ITERATIONS = 310_000;

export type KeyPair = { username: string; publicKey: string; secretKey: string; alg: 'ML-DSA-65' };
export type StoredKey = {
  username: string; publicKey: string; alg: 'ML-DSA-65';
  enc: { kdf: 'PBKDF2-SHA256'; iterations: number; salt: string; iv: string; ct: string };
};

const storeKey = (u: string) => `pqcoc.key.${u}`;
const sessionKey = (u: string) => `pqcoc.unlocked.${u}`;
const memory = new Map<string, KeyPair>();

export function generateKeyPair(username: string): KeyPair {
  const { publicKey, secretKey } = ml_dsa65.keygen(crypto.getRandomValues(new Uint8Array(32)));
  return { username, publicKey: b64encode(publicKey), secretKey: b64encode(secretKey), alg: 'ML-DSA-65' };
}

async function wrappingKey(password: string, salt: Uint8Array, iterations: number) {
  const base = await crypto.subtle.importKey('raw', utf8(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

export async function encryptKey(k: KeyPair, password: string): Promise<StoredKey> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const wk = await wrappingKey(password, salt, KDF_ITERATIONS);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: utf8(k.username + '|' + k.publicKey) }, wk, b64decode(k.secretKey)));
  return { username: k.username, publicKey: k.publicKey, alg: 'ML-DSA-65', enc: { kdf: 'PBKDF2-SHA256', iterations: KDF_ITERATIONS, salt: b64encode(salt), iv: b64encode(iv), ct: b64encode(ct) } };
}

export async function decryptKey(s: StoredKey, password: string): Promise<KeyPair> {
  const wk = await wrappingKey(password, b64decode(s.enc.salt), s.enc.iterations);
  try {
    const sk = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64decode(s.enc.iv), additionalData: utf8(s.username + '|' + s.publicKey) }, wk, b64decode(s.enc.ct)));
    return { username: s.username, publicKey: s.publicKey, secretKey: b64encode(sk), alg: 'ML-DSA-65' };
  } catch {
    throw new Error('Wrong password for this key.');
  }
}

export function getStored(username: string): StoredKey | null {
  try {
    const raw = localStorage.getItem(storeKey(username));
    return raw ? (JSON.parse(raw) as StoredKey) : null;
  } catch {
    return null;
  }
}

export function putStored(s: StoredKey) {
  try {
    localStorage.setItem(storeKey(s.username), JSON.stringify(s));
  } catch {
    /* storage blocked: the backup file still works */
  }
}

export const KEY_EVENT = 'pqcoc-key-unlocked';

function remember(k: KeyPair) {
  memory.set(k.username, k);
  setTimeout(() => window.dispatchEvent(new Event(KEY_EVENT)), 0);
  try {
    sessionStorage.setItem(sessionKey(k.username), JSON.stringify(k));
  } catch {
    /* memory only */
  }
}

export function getUnlocked(username: string): KeyPair | null {
  const m = memory.get(username);
  if (m) return m;
  try {
    const raw = sessionStorage.getItem(sessionKey(username));
    if (raw) {
      const k = JSON.parse(raw) as KeyPair;
      memory.set(username, k);
      return k;
    }
  } catch {
    /* ignore */
  }
  return null;
}

export function forgetUnlocked(username: string) {
  memory.delete(username);
  try {
    sessionStorage.removeItem(sessionKey(username));
  } catch {
    /* ignore */
  }
}

/** Unlock the stored key with the account password. If this browser has no copy,
 *  fetch the password-encrypted copy from the lab server (if the person kept one).
 *  Returns false when no key is available anywhere. */
export async function unlockWithPassword(username: string, password: string, fetchServerCopy?: () => Promise<StoredKey | null>): Promise<boolean> {
  let s = getStored(username);
  if (!s && fetchServerCopy) {
    s = await fetchServerCopy();
    if (s) putStored(s);
  }
  if (!s) return false;
  remember(await decryptKey(s, password));
  return true;
}

/** Register flow: store the new key encrypted and keep it unlocked for this tab. */
export async function storeNewKey(k: KeyPair, password: string): Promise<StoredKey> {
  const s = await encryptKey(k, password);
  putStored(s);
  remember(k);
  return s;
}

/** Import a backup file (encrypted, or an older plain one) and unlock it. */
export async function importBackup(text: string, username: string, expectedPublicKey: string, password: string) {
  const obj = JSON.parse(text);
  if (obj.username !== username) throw new Error(`This backup belongs to ${obj.username}.`);
  if (obj.publicKey !== expectedPublicKey) throw new Error('This key does not match your registered public key.');
  const k: KeyPair = obj.enc ? await decryptKey(obj as StoredKey, password) : (obj as KeyPair);
  putStored(obj.enc ? (obj as StoredKey) : await encryptKey(k, password));
  remember(k);
}

export function downloadBackup(s: StoredKey) {
  const blob = new Blob([JSON.stringify(s, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `forenseal-key-${s.username}.json`;
  a.click();
  URL.revokeObjectURL(a.href);
}

// Sign the exact bytes the server prepared, after checking they are the
// canonical form of the body shown to the user.
export function signBody(key: KeyPair, body: unknown, signBytesB64: string): string {
  const expected = utf8(canonical(body));
  const given = b64decode(signBytesB64);
  if (!bytesEqual(expected, given)) throw new Error('The server asked you to sign something different from what is shown. Not signing.');
  return b64encode(ml_dsa65.sign(given, b64decode(key.secretKey), { context: HANDLER_CONTEXT }));
}
