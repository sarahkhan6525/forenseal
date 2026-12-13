import { useEffect, useState, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { api, setSession, type Meta, type User } from '../api';
import { saveServerCopy } from '../lib/serverKey';
import { useAuth } from '../App';
import { IconCheck, IconDownload } from '../components/icons';
import { ErrorBox } from '../components/ui';
import { downloadBackup, generateKeyPair, storeNewKey, type StoredKey } from '../lib/keys';
import { DESK, ROLE_CARDS, roleBySlug } from '../lib/roles';
import { ROLE_ICON } from './Welcome';

export default function Register() {
  const { signIn } = useAuth();
  const [meta, setMeta] = useState<Meta | null>(null);
  const [form, setForm] = useState({ username: '', name: '', role: '', password: '', confirm: '' });
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState('');
  const [done, setDone] = useState<{ token: string; user: User; stored: StoredKey } | null>(null);
  const [saved, setSaved] = useState(false);
  const [keepCopy, setKeepCopy] = useState(true);
  const [params] = useSearchParams();
  const chosen = roleBySlug(params.get('role'));

  useEffect(() => {
    api
      .get<Meta>('/meta')
      .then((m) => {
        setMeta(m);
        const wanted = chosen && (m.has_users ? chosen.key !== 'admin' : chosen.key === 'admin') ? chosen.role : null;
        setForm((f) => ({ ...f, role: m.has_users ? wanted ?? m.roles[0] : 'Lab administrator' }));
      })
      .catch(setError);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  // The first account is the lab administrator; after that nobody can register as one.
  const roleOptions = !meta ? [] : meta.has_users ? meta.roles.filter((r) => r !== 'Lab administrator') : ['Lab administrator'];
  const adminTaken = !!meta?.has_users && chosen?.key === 'admin';
  const current = ROLE_CARDS.find((r) => r.role === form.role);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    if (form.password !== form.confirm) {
      setError(new Error('The two passwords do not match.'));
      return;
    }
    try {
      setBusy('Generating your ML-DSA-65 key pair in this browser…');
      const username = form.username.trim().toLowerCase();
      const key = generateKeyPair(username);
      setBusy(`Committee is certifying your public key (${meta?.t} of ${meta?.n} must agree)…`);
      const r = await api.post<{ token: string; user: User }>('/auth/register', {
        username, name: form.name, role: form.role, password: form.password, public_key: key.publicKey,
      });
      setBusy('Encrypting your private key with your password…');
      const stored = await storeNewKey(key, form.password);
      if (keepCopy) {
        setSession(r);
        await saveServerCopy(stored).catch(() => {});
      }
      setDone({ ...r, stored });
    } catch (err) {
      setError(err);
    } finally {
      setBusy('');
    }
  };

  if (done) {
    return (
      <div className="auth">
        <div className="auth-card">
          <div className="tag-tape" />
          <div>
            <div className="match">
              <span style={{ color: 'var(--seal)' }}>
                <IconCheck />
              </span>
              <h1>Key certified</h1>
            </div>
            <div className="callout seal">
              The committee sealed a certificate for your public key. Your private key stays in this browser, encrypted with your password.
            </div>
            <p className="small">
              Download the backup now: you need it to sign from another browser or computer. It is encrypted with your password, but keep it
              in a safe place.
            </p>
            <button className="btn" onClick={() => (downloadBackup(done.stored), setSaved(true))}>
              <IconDownload /> Download key backup
            </button>
            <button className="btn primary" style={{ justifyContent: 'center' }} onClick={() => signIn(done.token, done.user)}>
              {saved ? 'Enter the evidence locker' : 'Continue without a backup'}
            </button>
          </div>
        </div>
      </div>
    );
  }

  const set = (k: keyof typeof form) => (e: { target: { value: string } }) => setForm({ ...form, [k]: e.target.value });

  return (
    <div className="auth">
      <div className="auth-card">
        <div className="tag-tape" />
        <form onSubmit={submit}>
          <div>
            {current ? (
              <div className="row" style={{ gap: 12, flexWrap: 'nowrap', marginBottom: 8 }}>
                <span className={`role-icon role-${current.key}`}>{ROLE_ICON[current.key]}</span>
                <div>
                  <span className="eyebrow">New {current.role.toLowerCase()}</span>
                  <div className="small muted">Opens the {DESK[current.key].desk.toLowerCase()}</div>
                </div>
              </div>
            ) : (
              <span className="eyebrow">New examiner</span>
            )}
            <h1 style={{ marginTop: 4 }}>Register and create your signing key</h1>
            <p className="muted small" style={{ marginTop: 6 }}>
              A post-quantum ML-DSA-65 key is generated in your browser. Only its public half is sent; the committee certifies it.
              {meta && !meta.has_users && ' This first account becomes the lab administrator.'}
            </p>
          </div>
          {adminTaken && (
            <div className="callout tape small">
              This lab already has its administrator. Ask them if you need administrator rights, or register with your own role below.
            </div>
          )}
          <div className="field">
            <label htmlFor="name">Full name</label>
            <input id="name" type="text" value={form.name} onChange={set('name')} required />
          </div>
          <div className="form-grid">
            <div className="field">
              <label htmlFor="username">Username</label>
              <input id="username" type="text" value={form.username} onChange={set('username')} required pattern="[a-zA-Z0-9][a-zA-Z0-9_.\-]{1,31}" />
            </div>
            <div className="field">
              <label htmlFor="role">Role</label>
              <select id="role" value={form.role} onChange={set('role')}>
                {roleOptions.map((r) => (
                  <option key={r}>{r}</option>
                ))}
              </select>
            </div>
          </div>
          <div className="form-grid">
            <div className="field">
              <label htmlFor="pw">Password</label>
              <input id="pw" type="password" autoComplete="new-password" value={form.password} onChange={set('password')} required minLength={8} />
            </div>
            <div className="field">
              <label htmlFor="pw2">Repeat password</label>
              <input id="pw2" type="password" autoComplete="new-password" value={form.confirm} onChange={set('confirm')} required minLength={8} />
            </div>
          </div>
          <span className="hint small muted">At least 8 characters. It also encrypts your private key in this browser.</span>
          <label className="check-row small">
            <input type="checkbox" checked={keepCopy} onChange={(e) => setKeepCopy(e.target.checked)} />
            Keep a password-encrypted copy of my key on the lab server, so I can sign from other computers
          </label>
          <ErrorBox error={error} />
          {busy && <div className="callout">{busy}</div>}
          <button className="btn primary" disabled={!!busy || !meta} style={{ justifyContent: 'center' }}>
            Generate key and register
          </button>
          <p className="small muted">
            Already registered? <Link to={chosen ? `/login?role=${chosen.slug}` : '/login'}>Sign in</Link> ·{' '}
            <Link to="/">Choose another role</Link>
          </p>
        </form>
      </div>
    </div>
  );
}
