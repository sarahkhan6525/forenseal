import { useEffect, useState, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { api, setSession, type Meta, type User } from '../api';
import { fetchServerCopy } from '../lib/serverKey';
import { useAuth } from '../App';
import { BrandMark, IconScale } from '../components/icons';
import { ErrorBox } from '../components/ui';
import { unlockWithPassword } from '../lib/keys';
import { DESK, roleBySlug } from '../lib/roles';
import { ROLE_ICON } from './Welcome';

export default function Login() {
  const { signIn } = useAuth();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [meta, setMeta] = useState<Meta | null>(null);
  const [params] = useSearchParams();
  const chosen = roleBySlug(params.get('role'));

  useEffect(() => {
    api.get<Meta>('/meta').then(setMeta).catch(setError);
  }, []);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await api.post<{ token: string; user: User }>('/auth/login', { username, password });
      if (chosen && r.user.role !== chosen.role) {
        // Signed in at the wrong desk: do not open someone else's workspace.
        setSession(r);
        await api.post('/auth/logout').catch(() => {});
        setSession(null);
        throw new Error(`This account is registered as ${r.user.role}, not ${chosen.role}. Go back and choose “${r.user.role}”.`);
      }
      setSession(r);
      try {
        await unlockWithPassword(r.user.username, password, fetchServerCopy);
      } catch {
        /* key stored under an older password: the unlock prompt will ask */
      }
      signIn(r.token, r.user);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="auth">
      <div className="auth-card">
        <div className="tag-tape" />
        <form onSubmit={submit}>
          <div className="brand" style={{ padding: 0 }}>
            <BrandMark />
            <div>
              <b>FORENSEAL</b>
              <span>{meta?.lab_name ?? 'Evidence custody'}</span>
            </div>
          </div>
          {chosen ? (
            <div className="row" style={{ gap: 12, flexWrap: 'nowrap' }}>
              <span className={`role-icon role-${chosen.key}`}>{ROLE_ICON[chosen.key]}</span>
              <div>
                <span className="eyebrow">{DESK[chosen.key].desk}</span>
                <h1 style={{ marginTop: 2 }}>Sign in as {chosen.role.toLowerCase()}</h1>
              </div>
            </div>
          ) : (
            <div>
              <h1>Sign in to the evidence locker</h1>
              <p className="muted small" style={{ marginTop: 6 }}>
                Quorum-attested, post-quantum chain of custody for digital evidence.
              </p>
            </div>
          )}
          {meta && !meta.has_users && (
            <div className="callout tape">
              This lab is not set up yet. <Link to="/register?role=admin">Create the lab administrator account</Link> first.
            </div>
          )}
          <div className="field">
            <label htmlFor="u">Username</label>
            <input id="u" type="text" autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required />
          </div>
          <div className="field">
            <label htmlFor="p">Password</label>
            <input id="p" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
          </div>
          <ErrorBox error={error} />
          <button className="btn primary" disabled={busy} style={{ justifyContent: 'center' }}>
            {busy ? 'Signing in…' : 'Sign in'}
          </button>
          <div className="spread small">
            <Link to={chosen ? `/register?role=${chosen.slug}` : '/register'}>
              {chosen && chosen.key === 'admin' ? 'Register' : `New ${chosen ? chosen.role.toLowerCase() : 'examiner'}? Register`}
            </Link>
            <Link to="/">← Choose another role</Link>
          </div>
          <div className="spread small">
            <Link to="/verify" className="row" style={{ gap: 6 }}>
              <span style={{ width: 15, height: 15, display: 'inline-flex' }}>
                <IconScale />
              </span>
              Court verifier (no account)
            </Link>
          </div>
          {meta && (
            <p className="small muted mono">
              COMMITTEE {meta.t}/{meta.n} · KEY PERIOD {meta.period} · ML-DSA / SLH-DSA
            </p>
          )}
        </form>
      </div>
    </div>
  );
}
