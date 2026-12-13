// The optional password-encrypted key copy kept on the lab server.
import { api } from '../api';
import type { StoredKey } from './keys';

export const fetchServerCopy = (): Promise<StoredKey | null> => api.get<StoredKey>('/me/key-backup').catch(() => null);
export const saveServerCopy = (s: StoredKey) => api.put('/me/key-backup', { backup: s });
