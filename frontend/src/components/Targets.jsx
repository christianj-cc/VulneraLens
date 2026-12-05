import { useCallback, useEffect, useState } from 'react';
import { api } from '../api.js';
import { Badge, btnCls, btnGhostCls, ErrorMsg } from './ui.jsx';

export default function Targets() {
  const [targets, setTargets] = useState([]);
  const [statusInfo, setStatusInfo] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  const [checking, setChecking] = useState(false);

  const load = useCallback(async () => {
    setChecking(true);
    try {
      const [targetList, status] = await Promise.all([
        api('/targets'),
        api('/targets/status'),
      ]);
      setTargets(Array.isArray(targetList) ? targetList : []);
      setStatusInfo(status);
      setError('');
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
      setChecking(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  return (
    <div className="space-y-6">
      <ErrorMsg message={error} />

      <div className="scope-boundary">
        <div>
          <b>Authorized Scope Boundary</b>
          <p>
            VulneraLens restricts all reconnaissance and vulnerability scanning to the configured local DVWA lab target
            (<code>localhost</code>, <code>127.0.0.1</code>, <code>dvwa</code>).
          </p>
        </div>
        <div>
          <b>Arbitrary Target Registration Disabled</b>
          <p>
            External or client-supplied targets are blocked at the API layer (<code>403</code>) to prevent unauthorized scanning.
          </p>
        </div>
      </div>

      <section className="panel">
        <div className="panel-heading">
          <div>
            <h2>Configured DVWA Target Status</h2>
            <p>Live connectivity check from the VulneraLens backend to the configured lab target.</p>
          </div>
          <button className={btnCls} onClick={load} disabled={checking}>
            {checking ? 'Checking…' : '↻ Check reachability'}
          </button>
        </div>

        <div className="p-4 text-sm space-y-2">
          {statusInfo ? (
            <>
              <div className="flex flex-wrap items-center gap-3">
                <span className="font-mono font-semibold">{statusInfo.configured_url}</span>
                <Badge value={statusInfo.status === 'reachable' ? 'completed' : 'failed'} />
                <span className="text-xs text-ink/70">
                  {statusInfo.status === 'reachable'
                    ? `Reachable (HTTP ${statusInfo.http_status})`
                    : statusInfo.status === 'invalid_scope'
                      ? 'Scope error'
                      : 'Unreachable'}
                </span>
              </div>
              {statusInfo.error && (
                <p className="text-xs text-amber-800">{statusInfo.error}</p>
              )}
              {statusInfo.checked_at && (
                <p className="text-xs text-ink/50">
                  Last checked: {new Date(statusInfo.checked_at).toLocaleString()}
                </p>
              )}
            </>
          ) : (
            <p className="text-ink/60">Checking DVWA target status…</p>
          )}
        </div>
      </section>

      <section className="panel">
        <div className="panel-heading">
          <div>
            <h2>Registered Lab Targets</h2>
            <p>Targets persisted in the database and linked to security assessments.</p>
          </div>
          <span className="record-count">{targets.length} target(s)</span>
        </div>

        <div className="table-wrap">
          {loading ? (
            <p className="p-4 text-sm text-ink/60">Loading targets…</p>
          ) : (
            <table className="data-table">
              <thead>
                <tr>
                  <th>Target URL</th>
                  <th>Type</th>
                  <th>Authorization</th>
                  <th>Registered</th>
                </tr>
              </thead>
              <tbody>
                {targets.map((target) => (
                  <tr key={target.id}>
                    <td className="primary-cell font-mono">{target.target_url}</td>
                    <td>{target.target_type}</td>
                    <td>
                      <Badge value={target.authorized ? 'confirmed' : 'false_positive'} />
                    </td>
                    <td>
                      {target.created_at ? new Date(target.created_at).toLocaleDateString() : '—'}
                    </td>
                  </tr>
                ))}
                {!targets.length && (
                  <tr>
                    <td colSpan="4" className="empty-cell">No registered targets found.</td>
                  </tr>
                )}
              </tbody>
            </table>
          )}
        </div>
      </section>
    </div>
  );
}
