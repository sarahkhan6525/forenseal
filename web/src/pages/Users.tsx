import { api, type AdminUser } from '../api';
import { useAuth } from '../App';
import { ErrorBox, fmtTime, usePoll } from '../components/ui';

const ROLE_TONE: Record<string, string> = {
  'Lab administrator': 'tape', 'Seizing officer': 'info', 'Forensic analyst': 'seal', 'Evidence-room officer': '', 'Court expert': 'alert',
};

export default function Users() {
  const { user } = useAuth();
  const { data, error } = usePoll(() => api.get<AdminUser[]>('/admin/users'), 8000);
  if (!user?.is_admin) return <div className="page"><div className="callout tape">Only the lab administrator can see this page.</div></div>;
  const counts = (data ?? []).reduce<Record<string, number>>((m, u) => ({ ...m, [u.role]: (m[u.role] ?? 0) + 1 }), {});
  return (
    <div className="page">
      <div className="page-head">
        <div>
          <span className="eyebrow">Administration</span>
          <h1>People and signing keys</h1>
          <p>
            Everyone who can sign custody records. Each person's ML-DSA-65 public key was certified by the committee when they registered; the
            certificate is part of the sealed log, so the court verifier can check every signature.
          </p>
        </div>
      </div>
      <ErrorBox error={error} />
      <div className="stats">
        {Object.entries(counts).map(([r, n]) => (
          <div key={r} className="stat">
            <b>{n}</b>
            <span>{r}</span>
          </div>
        ))}
      </div>
      <div className="card">
        {!data ? (
          <div className="empty">Loading…</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Person</th>
                  <th>Role</th>
                  <th className="num">Holding</th>
                  <th className="num">Registered</th>
                  <th>Key certificate</th>
                  <th>Key copy on server</th>
                  <th>Joined</th>
                  <th>Last sign-in</th>
                </tr>
              </thead>
              <tbody>
                {data.map((u) => (
                  <tr key={u.username}>
                    <td>
                      <b>{u.name}</b>
                      <div className="muted small mono">@{u.username}</div>
                    </td>
                    <td>
                      <span className={`badge ${ROLE_TONE[u.role] ?? ''}`}>{u.role}</span>
                      {u.is_admin && <span className="badge tape" style={{ marginLeft: 4 }}>admin</span>}
                    </td>
                    <td className="num">{u.holding}</td>
                    <td className="num">{u.registered_items}</td>
                    <td>
                      <span className="badge seal">ML-DSA-65 certified</span>
                      <div className="hash small muted">{u.cert_hash.slice(0, 16)}…</div>
                    </td>
                    <td className="small">{u.server_key_copy ? 'Encrypted copy kept' : 'Browser only'}</td>
                    <td className="small">{fmtTime(u.created)}</td>
                    <td className="small">{u.last_seen ? fmtTime(u.last_seen) : '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <p className="small muted">
          New people register themselves from the sign-in page; their key is certified by {`the committee`} automatically. Roles decide which
          workspace and actions each person gets.
        </p>
      </div>
    </div>
  );
}
