import type { OperatorVote } from '../api';

const LABEL: Record<OperatorVote['state'], string> = { approved: 'Approved', waiting: 'Waiting', refused: 'Refused' };

/** Live progress of a sensitive step that needs the attestors' human operators. */
export default function OperatorProgress({ votes, t, n }: { votes: OperatorVote[]; t: number; n: number }) {
  const approved = votes.filter((v) => v.state === 'approved').length;
  return (
    <div className="callout tape">
      <div className="spread">
        <b>
          <span className="pulse-dot" style={{ marginRight: 8 }} />
          Waiting for the attestors' operators: {Math.min(approved, t)} of {t} approvals
        </b>
        <span className="small muted">committee {t} of {n}</span>
      </div>
      <p className="small" style={{ margin: '6px 0 8px' }}>
        This is a sensitive step. Every attestor has already checked the custody rules automatically; now {t} operators must each approve it in their own
        attestor console. It is sealed the moment the last approval needed arrives.
      </p>
      <div className="progress" aria-label={`${approved} of ${t} approvals`}>
        <i style={{ width: `${Math.min(100, (approved / t) * 100)}%` }} />
      </div>
      <div className="ops">
        {votes.map((v) => (
          <div key={v.attestor} className={`op ${v.state}`}>
            <span className="state">{LABEL[v.state]}</span>
            <b className="small">
              <span className="mono">A{v.attestor}</span> {v.name}
            </b>
            {v.state === 'refused' && v.reason && <span className="small muted">{v.reason}</span>}
          </div>
        ))}
      </div>
    </div>
  );
}
