import { useEffect, useState, type FormEvent } from 'react';
import { useAuth } from '../App';
import { getStored, getUnlocked, importBackup, putStored, unlockWithPassword } from '../lib/keys';
import { fetchServerCopy } from '../lib/serverKey';
import { IconKey } from './icons';

// Shown when this tab cannot sign yet: either the encrypted key needs the
// password, or this browser has no key and the backup file must be loaded.
export default function KeyGate({ onReady }: { onReady: () => void }) {
  const { user } = useAuth();
  const [password, setPassword] = useState('');
  const [file, setFile] = useState<File | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [, setFetched] = useState(false);
  useEffect(() => {
    if (user && !getStored(user.username)) {
      fetchServerCopy().then((c) => {
        if (c) putStored(c);
        setFetched(true);
      });
    }
  }, [user]);
  if (!user || getUnlocked(user.username)) return null;
  const stored = getStored(user.username);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      if (stored) await unlockWithPassword(user.username, password);
      else if (file) await importBackup(await file.text(), user.username, user.public_key, password);
      onReady();
    } catch (err) {
      setError((err as Error).message);
    }
    setBusy(false);
  };

  return (
    <form className="callout tape stack" onSubmit={submit}>
      <div className="row">
        <span style={{ width: 20, height: 20, color: 'var(--tape)', display: 'inline-flex' }}>
          <IconKey />
        </span>
        <b>{stored ? 'Unlock your signing key' : 'This browser does not have your signing key'}</b>
      </div>
      <p className="small">
        {stored
          ? 'Your ML-DSA-65 private key is stored encrypted in this browser. Enter your password to use it in this tab.'
          : 'Your private key never leaves the browser it was made in. Load the backup file you saved at registration.'}
      </p>
      <div className="row">
        {!stored && <input type="file" accept="application/json" aria-label="Key backup file" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />}
        <input type="password" placeholder="Password" aria-label="Password" value={password} onChange={(e) => setPassword(e.target.value)} style={{ maxWidth: 240 }} required />
        <button className="btn primary" disabled={busy || (!stored && !file)}>
          {busy ? 'Unlocking…' : 'Unlock'}
        </button>
      </div>
      {error && <p style={{ color: 'var(--alert)' }}>{error}</p>}
    </form>
  );
}
