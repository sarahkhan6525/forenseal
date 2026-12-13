import { useEffect, useState, type ReactNode } from 'react';
import { NavLink, useLocation } from 'react-router-dom';
import { api, type Stats } from '../api';
import { useAuth } from '../App';
import { forgetUnlocked } from '../lib/keys';
import { DESK, roleKey, type NavKey } from '../lib/roles';
import { BrandMark, IconTrace, IconBox, IconHome, IconList, IconOut, IconPeople, IconPlus, IconScale, IconShield, IconSun } from './icons';
import KeyGate from './KeyGate';
import { usePoll } from './ui';

export function applyTheme(t: 'dark' | 'light') {
  document.documentElement.dataset.theme = t;
  try {
    localStorage.setItem('pqcoc.theme', t);
  } catch {
    /* ignore */
  }
}

export function savedTheme(): 'dark' | 'light' {
  try {
    return localStorage.getItem('pqcoc.theme') === 'light' ? 'light' : 'dark';
  } catch {
    return 'dark';
  }
}

export default function Layout({ children }: { children: ReactNode }) {
  const { user, signOut } = useAuth();
  const loc = useLocation();
  const [, setTick] = useState(0);
  const [theme, setTheme] = useState(savedTheme());
  const { data: stats } = usePoll(() => api.get<Stats>('/stats'), 5000, [loc.pathname]);
  const printable = loc.pathname.endsWith('/report');
  const rk = roleKey(user);
  const desk = DESK[rk];

  useEffect(() => applyTheme(theme), [theme]);

  const logout = async () => {
    try {
      await api.post('/auth/logout');
    } catch {
      /* ignore */
    }
    if (user) forgetUnlocked(user.username);
    signOut();
  };

  const links: Record<NavKey, ReactNode> = {
    home: (
      <NavLink to="/" end key="home">
        <IconHome /> {desk.desk} {!!stats?.pending_for_me && <span className="count">{stats.pending_for_me}</span>}
      </NavLink>
    ),
    intake: (
      <NavLink to="/intake" key="intake">
        <IconPlus /> {rk === 'officer' ? 'Register seizure' : 'New intake'}
      </NavLink>
    ),
    items: (
      <NavLink to="/items" key="items">
        <IconBox /> {desk.locker}
      </NavLink>
    ),
    committee: (
      <NavLink to="/committee" key="committee">
        <IconShield /> Committee
      </NavLink>
    ),
    users: (
      <NavLink to="/users" key="users">
        <IconPeople /> People & keys
      </NavLink>
    ),
    verify: (
      <NavLink to="/verify" key="verify">
        <IconScale /> Court verifier
      </NavLink>
    ),
    trace: (
      <NavLink to="/trace" key="trace">
        <IconTrace /> Trace a copy
      </NavLink>
    ),
    log: (
      <NavLink to="/log" key="log">
        <IconList /> Sealed log
      </NavLink>
    ),
  };
  const work = desk.nav.filter((k) => ['home', 'intake', 'items'].includes(k));
  const assurance = desk.nav.filter((k) => !['home', 'intake', 'items'].includes(k));

  return (
    <div className={`shell role-${rk}`}>
      <a href="#main" className="skip-link">Skip to content</a>
      <aside className="side">
        <div className="brand">
          <BrandMark />
          <div>
            <b>FORENSEAL</b>
            <span>Evidence custody</span>
          </div>
        </div>
        <div className="role-chip">
          <span>{user?.role}</span>
        </div>
        <nav className="nav" aria-label="Main">
          <span className="nav-label">{desk.desk}</span>
          {work.map((k) => links[k])}
          {assurance.length > 0 && <span className="nav-label">{rk === 'admin' ? 'Administration' : 'Assurance'}</span>}
          {assurance.map((k) => links[k])}
        </nav>
        {stats && (
          <div className="side-status" title="Attestation committee status" role="status">
            <div className="spread">
              <span className="muted">Committee</span>
              <span className={stats.attestors_up >= stats.t ? 'badge seal' : 'badge alert'}>
                {stats.attestors_up}/{stats.n} up
              </span>
            </div>
            <div className="dots" aria-hidden="true">
              {Array.from({ length: stats.n }, (_, i) => (
                <i key={i} className={i < stats.attestors_up ? '' : 'off'} />
              ))}
            </div>
            <span className="muted">
              Threshold {stats.t} of {stats.n} · key period {stats.period}
            </span>
          </div>
        )}
        <div className="side-foot">
          <div>
            <b>{user?.name}</b>
            <div className="muted small">
              @{user?.username}
              {user?.is_admin ? ' · admin' : ''}
            </div>
          </div>
          <div className="row" style={{ gap: 6 }}>
            <button className="btn small ghost" onClick={logout}>
              <IconOut /> Sign out
            </button>
            <button className="btn small ghost" onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')} aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'} title={theme === 'dark' ? 'Light theme' : 'Dark theme'}>
              <IconSun />
            </button>
          </div>
        </div>
      </aside>
      <main className="main" id="main" tabIndex={-1}>
        {!printable && (
          <div className="page no-print" style={{ marginBottom: 18 }}>
            <KeyGate onReady={() => setTick((x) => x + 1)} />
          </div>
        )}
        {children}
      </main>
    </div>
  );
}
