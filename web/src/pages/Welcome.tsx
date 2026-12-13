import { useEffect, useState, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { api, type Meta } from '../api';
import { BrandMark, IconChart, IconExtract, IconGavel, IconInbox, IconKey, IconPlus, IconScale, IconShield } from '../components/icons';
import { ErrorBox } from '../components/ui';
import { ROLE_CARDS, type RoleKey } from '../lib/roles';

export const ROLE_ICON: Record<RoleKey, ReactNode> = {
  admin: <IconShield />, officer: <IconPlus />, analyst: <IconExtract />, storekeeper: <IconInbox />, court: <IconGavel />,
};

/** First screen when nobody is signed in: "Who are you?" */
export default function Welcome() {
  const [meta, setMeta] = useState<Meta | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [showConsoles, setShowConsoles] = useState(false);
  useEffect(() => {
    api.get<Meta>('/meta').then(setMeta).catch(setError);
  }, []);
  const fresh = meta ? !meta.has_users : false;

  return (
    <div className="welcome">
      <header className="welcome-head">
        <div className="brand" style={{ padding: 0 }}>
          <BrandMark />
          <div>
            <b>FORENSEAL</b>
            <span>{meta?.lab_name ?? 'Quantum-safe evidence custody'}</span>
          </div>
        </div>
        {meta && (
          <span className="small muted mono">
            COMMITTEE {meta.t}/{meta.n} · KEY PERIOD {meta.period}
          </span>
        )}
      </header>
      <div className="tag-tape" />
      <div className="welcome-body">
        <span className="eyebrow">Digital evidence custody</span>
        <h1>Who are you?</h1>
        <p className="muted">Choose your role. Each role has its own desk, its own tools and its own permissions.</p>
        <ErrorBox error={error} />
        {fresh && (
          <div className="callout tape">
            <b>This lab is not set up yet.</b> The lab administrator creates the first account; everyone else can register after that.
          </div>
        )}
        <div className="role-grid">
          {ROLE_CARDS.map((r) => {
            const locked = fresh && r.key !== 'admin';
            const to = fresh && r.key === 'admin' ? `/register?role=admin` : `/login?role=${r.slug}`;
            const body = (
              <>
                <span className="role-icon">{ROLE_ICON[r.key]}</span>
                <b>{r.role}</b>
                <span className="small muted">{r.blurb}</span>
                <span className="role-go small">
                  {locked ? 'Available after the lab is set up' : fresh && r.key === 'admin' ? 'Set up this lab →' : 'Sign in or register →'}
                </span>
              </>
            );
            return locked ? (
              <div key={r.slug} className={`role-card role-${r.key} locked`} aria-disabled="true">
                {body}
              </div>
            ) : (
              <Link key={r.slug} to={to} className={`role-card role-${r.key}`}>
                {body}
              </Link>
            );
          })}
          <button type="button" className="role-card role-attestor" onClick={() => setShowConsoles((v) => !v)} disabled={fresh}>
            <span className="role-icon">
              <IconKey />
            </span>
            <b>Attestor operator</b>
            <span className="small muted">Holds one share of the committee key and approves sensitive steps for one attestor.</span>
            <span className="role-go small">{fresh ? 'Available after the lab is set up' : showConsoles ? 'Choose your attestor ↓' : 'Open my attestor console →'}</span>
          </button>
          <Link to="/verify" className="role-card role-public">
            <span className="role-icon">
              <IconScale />
            </span>
            <b>Judge, defence or auditor</b>
            <span className="small muted">Check a custody bundle against the evidence file. No account needed.</span>
            <span className="role-go small">Open the court verifier →</span>
          </Link>
          <Link to="/evaluation" className="role-card role-eval">
            <span className="role-icon">
              <IconChart />
            </span>
            <b>Evaluation and proofs</b>
            <span className="small muted">Live measurements on NIST reference files and the Tamarin security proofs. No account needed.</span>
            <span className="role-go small">See the evaluation →</span>
          </Link>
        </div>
        {showConsoles && meta && (
          <section className="card" style={{ marginTop: 14 }}>
            <h2>Attestor consoles</h2>
            <p className="small muted" style={{ marginTop: 0 }}>
              Each attestor has its own console and its own operator password, on the computer where that attestor runs.
            </p>
            <div className="ops">
              {meta.attestors.map((a) => (
                <a key={a.id} className="op" href={a.console_url} target="_blank" rel="noreferrer">
                  <span className="mono small" style={{ color: 'var(--tape)' }}>
                    A{a.id}
                  </span>
                  <b>{a.name}</b>
                  <span className="small muted">Open console ↗</span>
                </a>
              ))}
            </div>
          </section>
        )}
        <p className="small muted" style={{ marginTop: 18 }}>
          Every record is signed with post-quantum keys and sealed by {meta?.t ?? 3} of {meta?.n ?? 4} independent attestors.
        </p>
      </div>
    </div>
  );
}
