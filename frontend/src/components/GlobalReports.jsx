import { useEffect, useState } from 'react';
import { api, downloadReport } from '../api.js';
import { Badge, btnCls, ErrorMsg } from './ui.jsx';

export default function GlobalReports() {
  const [assessments, setAssessments] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(null);

  useEffect(() => {
    api('/reports')
      .then((rows) => {
        setAssessments(Array.isArray(rows) ? rows : []);
        setError('');
      })
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false));
  }, []);

  async function exportPdf(a) {
    setBusy(a.assessment_id);
    setError('');
    try {
      await downloadReport(a.assessment_id);
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="space-y-4">
      <ErrorMsg message={error} />

      <p className="helper-text !mx-0">
        Reports are available globally. PDF exports include confirmed findings only, along with target scope, scan execution history, evidence, AI triage, assessor verification remarks, and remediation.
      </p>

      {loading && <div className="notice">Loading assessment report summaries…</div>}

      {!loading && assessments.map((a) => (
        <section className="panel p-4 space-y-3" key={a.assessment_id}>
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h2 className="font-semibold">{a.assessment_name}</h2>
              <p className="text-xs text-ink/60">
                Assessment #{a.assessment_id} · {a.created_at ? new Date(a.created_at).toLocaleDateString() : 'Date unavailable'}
              </p>
            </div>
            <Badge value={a.status} />
          </div>

          <div className="report-summary">
            <div><span>Scan runs</span><strong>{a.scan_count}</strong></div>
            <div><span>Total findings</span><strong>{a.finding_count}</strong></div>
            <div><span>Confirmed</span><strong>{a.confirmed_count}</strong></div>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <button
              className={btnCls}
              disabled={busy === a.assessment_id}
              onClick={() => exportPdf(a)}
            >
              {busy === a.assessment_id ? 'Preparing PDF…' : 'Export confirmed findings PDF'}
            </button>
            {Number(a.confirmed_count) === 0 && (
              <span className="text-xs text-ink/60">
                No confirmed findings yet — PDF will contain scan summary and 0 confirmed findings.
              </span>
            )}
          </div>
        </section>
      ))}

      {!loading && !assessments.length && (
        <div className="panel empty-cell">No active assessments available for reports.</div>
      )}
    </div>
  );
}
