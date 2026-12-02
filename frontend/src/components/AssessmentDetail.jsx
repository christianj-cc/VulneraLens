import { useCallback, useEffect, useMemo, useState } from 'react';
import { api, downloadReport } from '../api.js';
import { Badge, btnCls, btnGhostCls, ErrorMsg, inputCls } from './ui.jsx';
import { AiPanel, ReviewPanel, SEVERITIES, WalkthroughPanel } from './FindingPanels.jsx';

const PAGE_SIZE = 25;

export default function AssessmentDetail({ assessment, section = 'overview' }) {
  const id = assessment.id;
  const [targets, setTargets] = useState([]);
  const [scans, setScans] = useState([]);
  const [findings, setFindings] = useState([]);
  const [dashboard, setDashboard] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    try {
      const [t, s, f, d] = await Promise.all([
        api(`/targets?assessment_id=${id}`),
        api(`/scans?assessment_id=${id}`),
        api(`/findings?assessment_id=${id}`),
        api(`/assessments/${id}/dashboard`),
      ]);
      setTargets(t);
      setScans(s);
      setFindings(f);
      setDashboard(d);
      setError('');
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }, [id]);

  useEffect(() => {
    setLoading(true);
    load();
  }, [load]);

  useEffect(() => {
    if (!scans.some((scan) => ['queued', 'running'].includes(scan.status))) return;
    const timer = window.setInterval(load, 3000);
    return () => window.clearInterval(timer);
  }, [scans, load]);

  const targetOrigin = useMemo(() => {
    try {
      return new URL(targets[0]?.target_url || 'http://127.0.0.1:8080').origin;
    } catch {
      return 'http://127.0.0.1:8080';
    }
  }, [targets]);

  if (loading && !dashboard) {
    return <div className="notice">Loading assessment workspace…</div>;
  }

  return (
    <div className="space-y-6">
      <ErrorMsg message={error} />

      {section === 'assessment-scans' && (
        <Scans
          assessmentId={id}
          targets={targets}
          scans={scans}
          reload={load}
          setError={setError}
        />
      )}
      {section === 'overview' && dashboard && (
        <DashboardSection
          dashboard={dashboard}
          scans={scans}
          findings={findings}
          targets={targets}
        />
      )}
      {section === 'assessment-findings' && (
        <Findings
          scans={scans}
          findings={findings}
          targetOrigin={targetOrigin}
          reload={load}
          setError={setError}
        />
      )}
      {section === 'assessment-reports' && (
        <Reports
          assessment={assessment}
          findings={findings}
          onExport={() => downloadReport(id).catch((e) => setError(e.message))}
        />
      )}
    </div>
  );
}

function DashboardSection({ dashboard, scans, findings, targets }) {
  const pending = dashboard.byStatus.open || 0;
  const confirmed = dashboard.byStatus.confirmed || 0;
  const rejected = dashboard.byStatus.false_positive || 0;

  return (
    <>
      <div className="summary-strip">
        <Summary label="Registered targets" value={targets.length} detail="Authorized assets" />
        <Summary label="Recorded scans" value={scans.length} detail="Nmap, DNS, ZAP or Nikto" />
        <Summary label="Total findings" value={dashboard.totalFindings} detail="Imported and manual observations" />
        <Summary label="Awaiting review" value={pending} detail="Requires assessor decision" />
      </div>

      <div className="dashboard-columns">
        <section className="panel">
          <div className="panel-heading">
            <div>
              <h2>Findings by severity</h2>
              <p>Current severity assigned to each finding.</p>
            </div>
          </div>
          <div className="severity-list">
            {Object.entries(dashboard.bySeverity).map(([key, value]) => (
              <div className="severity-row" key={key}>
                <span className={`severity-dot sev-${key}`} />
                <span className="severity-name">
                  {key === 'info' ? 'Informational' : key[0].toUpperCase() + key.slice(1)}
                </span>
                <strong>{value}</strong>
                <div className="severity-track">
                  <i style={{ width: `${dashboard.totalFindings ? (value / dashboard.totalFindings) * 100 : 0}%` }} />
                </div>
              </div>
            ))}
          </div>
        </section>

        <section className="panel">
          <div className="panel-heading">
            <div>
              <h2>Verification progress</h2>
              <p>Human review determines the final status.</p>
            </div>
          </div>
          <div className="verification-summary">
            <div><strong>{pending}</strong><span>Pending review</span></div>
            <div><strong>{confirmed}</strong><span>Confirmed</span></div>
            <div><strong>{rejected}</strong><span>Rejected</span></div>
          </div>
          <div className="workflow-note">
            <b>Human decision required</b>
            <p>AI analysis is advisory. Only findings confirmed by an assessor are included in the final PDF report.</p>
          </div>
        </section>
      </div>

      <section className="panel">
        <div className="panel-heading">
          <div>
            <h2>Recent findings</h2>
            <p>Latest observations from this assessment.</p>
          </div>
        </div>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Finding</th>
                <th>Severity</th>
                <th>Status</th>
                <th>Source</th>
              </tr>
            </thead>
            <tbody>
              {findings.slice(0, 8).map((f) => (
                <tr key={f.id}>
                  <td className="primary-cell">{f.title}</td>
                  <td><Badge kind="severity" value={f.severity} /></td>
                  <td><Badge value={f.status} /></td>
                  <td>{f.source_tool || f.scanner_type || 'Recorded finding'}</td>
                </tr>
              ))}
              {!findings.length && (
                <tr>
                  <td colSpan="4" className="empty-cell">No findings recorded for this assessment.</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      <section className="panel">
        <div className="panel-heading">
          <div>
            <h2>Scan activity</h2>
            <p>Execution status of reconnaissance and web application scans.</p>
          </div>
        </div>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Scan</th>
                <th>Target</th>
                <th>Status</th>
                <th>Started</th>
              </tr>
            </thead>
            <tbody>
              {scans.slice(0, 8).map((scan) => (
                <tr key={scan.id}>
                  <td className="primary-cell">
                    #{scan.id} · {scan.scanner_type}
                    <ScanLog scanId={scan.id} />
                  </td>
                  <td>{scan.target_url}</td>
                  <td>
                    <Badge value={scan.status} />
                    {['queued', 'running'].includes(scan.status) && (
                      <span className="ml-2 text-xs text-ink/60">{scan.progress_pct ?? 0}%</span>
                    )}
                  </td>
                  <td>
                    {scan.started_at ? new Date(scan.started_at).toLocaleString() : '—'}
                    {scan.completed_at && (
                      <div className="text-xs text-ink/50">Ended {new Date(scan.completed_at).toLocaleTimeString()}</div>
                    )}
                    {scan.duration_ms != null && (
                      <div className="text-xs text-ink/50">{(scan.duration_ms / 1000).toFixed(1)}s</div>
                    )}
                  </td>
                </tr>
              ))}
              {!scans.length && (
                <tr>
                  <td colSpan="4" className="empty-cell">No scans have been started for this assessment.</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}

function ScanLog({ scanId }) {
  const [open, setOpen] = useState(false);
  const [data, setData] = useState(null);
  const [error, setError] = useState('');

  async function toggle() {
    const next = !open;
    setOpen(next);
    if (next && !data) {
      try {
        setData(await api(`/scans/${scanId}/details`));
      } catch (e) {
        setError(e.message);
      }
    }
  }

  return (
    <div className="mt-1">
      <button className="text-button text-xs" onClick={toggle}>
        {open ? 'Hide execution details' : 'Execution details'}
      </button>
      {open && (
        <div className="mt-1 max-w-xl whitespace-normal text-xs space-y-1">
          {error && <p>{error}</p>}
          {data?.tool_runs?.map((r) => (
            <div className="border border-line p-2" key={r.id}>
              <b>{r.tool_name}</b> · {r.status} · {r.duration_ms ?? '—'} ms
              {r.error_message && <p className="text-red-600">{r.error_message}</p>}
              {r.stdout_text && (
                <details>
                  <summary>Output</summary>
                  <pre className="max-h-36 overflow-auto whitespace-pre-wrap">{r.stdout_text}</pre>
                </details>
              )}
              {r.stderr_text && (
                <details>
                  <summary>Error output</summary>
                  <pre className="max-h-36 overflow-auto whitespace-pre-wrap">{r.stderr_text}</pre>
                </details>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function Summary({ label, value, detail }) {
  return (
    <div className="summary-item">
      <span>{label}</span>
      <strong>{value}</strong>
      <small>{detail}</small>
    </div>
  );
}

function Reports({ assessment, findings, onExport }) {
  const [busy, setBusy] = useState(false);
  const confirmed = findings.filter((f) => f.status === 'confirmed');

  async function handleExport() {
    setBusy(true);
    try {
      await onExport();
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="panel">
      <div className="panel-heading">
        <div>
          <h2>Security assessment report</h2>
          <p>{assessment.name}</p>
        </div>
        <button className={btnCls} disabled={busy} onClick={handleExport}>
          {busy ? 'Preparing PDF…' : 'Export PDF'}
        </button>
      </div>
      <div className="report-summary">
        <div><span>Confirmed findings</span><strong>{confirmed.length}</strong></div>
        <div><span>Excluded from report</span><strong>{findings.length - confirmed.length}</strong></div>
      </div>
      <p className="helper-text">
        The PDF contains confirmed findings only, including target metadata, scan execution logs, evidence, AI triage details, assessor verification notes, and remediation. Pending and rejected findings are excluded.
      </p>
      <h3 className="subheading">Included findings</h3>
      {confirmed.length ? (
        confirmed.map((f) => (
          <div className="report-finding" key={f.id}>
            <Badge kind="severity" value={f.severity} />
            <strong>{f.title}</strong>
            <span>{f.affected_url || 'No affected URL recorded'}</span>
          </div>
        ))
      ) : (
        <p className="empty-cell">No confirmed findings are available for export.</p>
      )}
    </section>
  );
}

function Section({ title, children }) {
  return (
    <section className="space-y-3">
      <h3 className="border-b border-line pb-1 text-base font-semibold">{title}</h3>
      {children}
    </section>
  );
}

function Scans({ assessmentId, targets, scans, reload, setError }) {
  const [targetId, setTargetId] = useState('');
  const [scanner, setScanner] = useState('nmap_dns');
  const [expandedScan, setExpandedScan] = useState(null);
  const [scanDetails, setScanDetails] = useState({});
  const [scanArchiveView, setScanArchiveView] = useState(false);
  const [targetStatus, setTargetStatus] = useState(null);
  const [starting, setStarting] = useState(false);
  const [scanList, setScanList] = useState(scans);

  useEffect(() => {
    api('/targets/status').then(setTargetStatus).catch((e) => setError(e.message));
  }, [setError]);

  useEffect(() => {
    setScanList(scans);
  }, [scans]);

  useEffect(() => {
    if (scanArchiveView) {
      api(`/scans?assessment_id=${assessmentId}&archived=1`)
        .then(setScanList)
        .catch((e) => setError(e.message));
    } else {
      setScanList(scans);
    }
  }, [scanArchiveView, assessmentId, scans, setError]);

  useEffect(() => {
    if (!targetId && targets.length) setTargetId(String(targets[0].id));
  }, [targets, targetId]);

  async function archiveScan(scan) {
    try {
      await api(`/scans/${scan.id}/${scanArchiveView ? 'restore' : 'archive'}`, { method: 'POST' });
      setScanList((prev) => prev.filter((x) => x.id !== scan.id));
      reload();
    } catch (e) {
      setError(e.message);
    }
  }

  async function cancelScan(scanId) {
    try {
      await api(`/scans/${scanId}/cancel`, { method: 'POST' });
      reload();
    } catch (e) {
      setError(e.message);
    }
  }

  async function showDetails(id) {
    if (expandedScan === id) {
      setExpandedScan(null);
      return;
    }

    setExpandedScan(id);
    setScanDetails((prev) => ({ ...prev, [id]: { loading: true } }));

    try {
      const detail = await api(`/scans/${id}/details`);
      setScanDetails((prev) => ({
        ...prev,
        [id]: { ...detail, loading: false, error: null },
      }));
    } catch (err) {
      setScanDetails((prev) => ({
        ...prev,
        [id]: { loading: false, error: err.message },
      }));
    }
  }

  useEffect(() => {
    if (!expandedScan || !scans.some((scan) => scan.id === expandedScan && ['queued', 'running'].includes(scan.status))) {
      return;
    }
    const timer = window.setInterval(
      () =>
        api(`/scans/${expandedScan}/details`)
          .then((detail) =>
            setScanDetails((prev) => ({ ...prev, [expandedScan]: { ...detail, loading: false, error: null } }))
          )
          .catch((err) =>
            setScanDetails((prev) => ({ ...prev, [expandedScan]: { loading: false, error: err.message } }))
          ),
      3000
    );
    return () => window.clearInterval(timer);
  }, [expandedScan, scans]);

  async function add(e) {
    e.preventDefault();
    if (starting) return;
    setStarting(true);
    try {
      await api('/scans', {
        method: 'POST',
        body: {
          assessment_id: assessmentId,
          target_id: Number(targetId),
          scanner_type: scanner,
        },
      });
      reload();
    } catch (err) {
      setError(err.message);
    } finally {
      setStarting(false);
    }
  }

  return (
    <Section title="Assessment activity">
      <p className="helper-text !mx-0">
        Run tools only against the configured DVWA instance. Each tool run saves its configuration, timestamps, duration, progress, version when available, raw output, parsed results, and error output in Tool details.
      </p>

      <details className="panel p-3 text-sm">
        <summary className="font-semibold cursor-pointer">Tool information and limitations</summary>
        <div className="mt-2 space-y-2">
          <p><b>Nmap:</b> identifies open ports and service/version details; service detection may be incomplete or inaccurate.</p>
          <p><b>DNS Enumeration:</b> resolves the configured hostname to address records; it does not perform broad third-party domain enumeration.</p>
          <p><b>OWASP ZAP:</b> spiders and checks DVWA using its API and configured authentication; scans may miss vulnerabilities and active checks can modify test data.</p>
          <p><b>Nikto:</b> checks web-server configuration and common exposed resources; findings are indicators that require manual verification.</p>
        </div>
      </details>

      <div className="border border-line p-3 text-sm">
        <b>Configured DVWA target:</b> {targets[0]?.target_url || 'Loading target…'}{' '}
        <span className="ml-2">
          {targetStatus?.status === 'reachable'
            ? 'Reachable'
            : targetStatus?.status === 'unreachable'
              ? 'Unreachable'
              : 'Checking…'}
        </span>
        {targetStatus?.http_status && <span> · HTTP {targetStatus.http_status}</span>}
        {targetStatus?.error && <p className="text-amber-700">{targetStatus.error}</p>}
      </div>

      {targets.length === 0 && (
        <p className="text-sm text-ink/60">
          The configured DVWA target is not linked. Reopen or recreate the assessment after checking DVWA configuration.
        </p>
      )}

      <form onSubmit={add} className="flex flex-wrap items-end gap-3">
        <div className="min-w-64 border border-line bg-surface px-3 py-2 text-sm">
          <span className="block text-xs text-ink/60">Fixed assessment target</span>
          <strong className="font-mono">{targets[0]?.target_url || 'DVWA target not configured'}</strong>
        </div>
        <select className={`${inputCls} !w-auto`} value={scanner} onChange={(e) => setScanner(e.target.value)}>
          <option value="nmap_dns">Nmap + DNS Enumeration</option>
          <option value="zap">OWASP ZAP</option>
          <option value="nikto">Nikto Web Server Checks</option>
        </select>
        <button className={btnGhostCls} disabled={targets.length === 0 || starting}>
          {starting ? 'Starting…' : 'Start scan'}
        </button>
      </form>

      <div className="flex justify-between items-center mt-3">
        <b>{scanArchiveView ? 'Archived scan runs' : 'Scan activity'}</b>
        <button className="text-button" onClick={() => setScanArchiveView((v) => !v)}>
          {scanArchiveView ? 'Show active scans' : 'View archived scans'}
        </button>
      </div>

      <ul className="text-sm">
        {scanList.map((s) => (
          <li key={s.id} className="border-b border-line py-2">
            <div className="flex flex-wrap items-center gap-2">
              <span>Scan #{s.id} — {s.scanner_type} on</span>
              <span className="font-mono text-xs">{s.target_url}</span>
              <Badge value={s.status} />
              {['queued', 'running'].includes(s.status) && (
                <span className="text-xs text-ink/60">{s.progress_pct ?? 0}%</span>
              )}
              {s.duration_ms != null && (
                <span className="text-xs text-ink/50">{(s.duration_ms / 1000).toFixed(1)}s</span>
              )}
              <button className="text-button" onClick={() => showDetails(s.id)}>
                {expandedScan === s.id ? 'Hide tool details' : 'Tool details'}
              </button>
              {!scanArchiveView && ['queued', 'running'].includes(s.status) && (
                <button className="text-button text-red-700" onClick={() => cancelScan(s.id)}>
                  Cancel
                </button>
              )}
              <button className="text-button" onClick={() => archiveScan(s)}>
                {scanArchiveView ? 'Restore' : 'Archive'}
              </button>
            </div>

            {s.error_message && s.status === 'failed' && expandedScan !== s.id && (
              <p className="mt-1 text-xs text-red-700">{s.error_message}</p>
            )}

            {expandedScan === s.id && (
              <div className="mt-2 border-l-2 border-line pl-3 text-xs space-y-3">
                {scanDetails[s.id]?.loading && <p>Loading execution details…</p>}
                {scanDetails[s.id]?.error && (
                  <p className="text-red-600">Error loading details: {scanDetails[s.id].error}</p>
                )}

                {scanDetails[s.id]?.tool_runs?.map((run) => (
                  <div key={run.id} className="space-y-1 border-b border-line pb-3">
                    <div className="flex items-center gap-2">
                      <b>{run.tool_name}</b>
                      <Badge value={run.status} />
                    </div>
                    <p>Progress: {run.progress_pct ?? 0}% · Version: {run.tool_version || 'Not recorded'}</p>
                    <p><b>Workflow/configuration:</b> {run.command_config || 'Not recorded'}</p>
                    <p>
                      Started: {run.started_at ? new Date(run.started_at).toLocaleString() : '—'}
                      {' · '}Finished: {run.completed_at ? new Date(run.completed_at).toLocaleString() : '—'}
                      {' · '}Duration: {run.duration_ms ?? '—'} ms
                    </p>
                    {run.error_message && <p className="text-red-600">{run.error_message}</p>}
                    {run.stdout_text && (
                      <details>
                        <summary>Stdout</summary>
                        <pre className="whitespace-pre-wrap max-h-48 overflow-auto">{run.stdout_text}</pre>
                      </details>
                    )}
                    {run.stderr_text && (
                      <details>
                        <summary>Stderr</summary>
                        <pre className="whitespace-pre-wrap max-h-48 overflow-auto">{run.stderr_text}</pre>
                      </details>
                    )}
                    {run.parsed_results && (
                      <details>
                        <summary>Parsed results</summary>
                        <pre className="whitespace-pre-wrap max-h-48 overflow-auto">
                          {typeof run.parsed_results === 'string'
                            ? run.parsed_results
                            : JSON.stringify(run.parsed_results, null, 2)}
                        </pre>
                      </details>
                    )}
                  </div>
                ))}

                {scanDetails[s.id] &&
                  !scanDetails[s.id].loading &&
                  !scanDetails[s.id].error &&
                  (scanDetails[s.id].tool_runs || []).length === 0 && (
                    <p>No tool execution records were returned.</p>
                  )}
              </div>
            )}
          </li>
        ))}
      </ul>

      {scanList.length === 0 && (
        <p className="text-sm text-ink/60">No {scanArchiveView ? 'archived' : 'active'} scans.</p>
      )}
    </Section>
  );
}

function Findings({ scans, findings, targetOrigin, reload, setError }) {
  const empty = { scan_id: '', title: '', severity: 'info', affected_url: '', description: '', evidence: '', remediation: '' };
  const [form, setForm] = useState(empty);
  const [reviewing, setReviewing] = useState(null);
  const [analyzing, setAnalyzing] = useState(null);
  const [busyId, setBusyId] = useState(null);
  const [aiNotes, setAiNotes] = useState({});
  const [recreating, setRecreating] = useState(null);
  const [search, setSearch] = useState('');
  const [sevFilter, setSevFilter] = useState('all');
  const [statusFilter, setStatusFilter] = useState('all');
  const [limit, setLimit] = useState(PAGE_SIZE);

  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });

  async function add(e) {
    e.preventDefault();
    try {
      await api('/findings', { method: 'POST', body: { ...form, scan_id: Number(form.scan_id) } });
      setForm(empty);
      reload();
    } catch (err) {
      setError(err.message);
    }
  }

  async function analyze(fid) {
    setAnalyzing(fid);
    try {
      const res = await api(`/findings/${fid}/analyze`, { method: 'POST', body: {} });
      setAiNotes((n) => ({ ...n, [fid]: res.ai_errors ?? [] }));
      reload();
    } catch (err) {
      setError(err.message);
    } finally {
      setAnalyzing(null);
    }
  }

  async function archiveFinding(fid) {
    setBusyId(fid);
    try {
      await api(`/findings/${fid}/archive`, { method: 'POST' });
      reload();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusyId(null);
    }
  }

  const filtered = useMemo(() => {
    const term = search.trim().toLowerCase();
    return findings.filter((f) => {
      if (sevFilter !== 'all' && f.severity !== sevFilter) return false;
      if (statusFilter !== 'all' && f.status !== statusFilter) return false;
      if (!term) return true;
      return `${f.title || ''} ${f.affected_url || ''} ${f.affected_parameter || ''} ${f.description || ''} ${f.source_tool || ''}`
        .toLowerCase()
        .includes(term);
    });
  }, [findings, search, sevFilter, statusFilter]);

  const visible = filtered.slice(0, limit);

  return (
    <Section title={`Findings (${filtered.length} of ${findings.length})`}>
      {scans.length > 0 && (
        <form onSubmit={add} className="grid gap-3 border border-line bg-surface p-3 md:grid-cols-3">
          <select className={inputCls} value={form.scan_id} onChange={set('scan_id')} required>
            <option value="">Scan…</option>
            {scans.map((s) => <option key={s.id} value={s.id}>#{s.id} {s.scanner_type}</option>)}
          </select>
          <input className={inputCls} placeholder="Title" value={form.title} onChange={set('title')} required minLength={2} />
          <select className={inputCls} value={form.severity} onChange={set('severity')}>
            {SEVERITIES.map((s) => <option key={s}>{s}</option>)}
          </select>
          <input className={inputCls} placeholder="Affected URL (in DVWA scope or /path)" value={form.affected_url} onChange={set('affected_url')} />
          <input className={inputCls} placeholder="Description" value={form.description} onChange={set('description')} />
          <input className={inputCls} placeholder="Evidence" value={form.evidence} onChange={set('evidence')} />
          <input className={`${inputCls} md:col-span-2`} placeholder="Remediation" value={form.remediation} onChange={set('remediation')} />
          <button className={btnCls}>Add manual finding</button>
        </form>
      )}

      <div className="flex flex-wrap gap-2 items-center">
        <input
          className={`${inputCls} !w-60`}
          placeholder="Search findings…"
          value={search}
          onChange={(e) => { setSearch(e.target.value); setLimit(PAGE_SIZE); }}
        />
        <select
          className={`${inputCls} !w-auto`}
          value={sevFilter}
          onChange={(e) => { setSevFilter(e.target.value); setLimit(PAGE_SIZE); }}
        >
          <option value="all">All severities</option>
          {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <select
          className={`${inputCls} !w-auto`}
          value={statusFilter}
          onChange={(e) => { setStatusFilter(e.target.value); setLimit(PAGE_SIZE); }}
        >
          <option value="all">All statuses</option>
          <option value="open">Pending review</option>
          <option value="confirmed">Confirmed</option>
          <option value="false_positive">Rejected</option>
          <option value="mitigated">Mitigated</option>
        </select>
      </div>

      {filtered.length === 0 && (
        <p className="text-sm text-ink/60">
          {findings.length ? 'No findings match the current filter.' : 'No findings yet.'}
        </p>
      )}

      {visible.map((f) => (
        <div key={f.id} className="finding-card">
          <div className="flex flex-wrap items-center gap-2">
            <Badge kind="severity" value={f.severity} />
            <Badge value={f.status} />
            <span className="finding-title">{f.title}</span>
            <span className="text-xs text-ink/60">
              {f.source_tool || f.scanner_type || 'Scan'} · {f.review_count} review(s)
            </span>
            <button className="ml-auto text-accent underline" disabled={analyzing === f.id} onClick={() => analyze(f.id)}>
              {analyzing === f.id ? 'Analyzing…' : f.ai_explanation ? 'Re-analyze' : 'Analyze with AI'}
            </button>
            <button className="text-accent underline" onClick={() => setRecreating(recreating === f.id ? null : f.id)}>
              {recreating === f.id ? 'Hide walkthrough' : 'Recreate vulnerability'}
            </button>
            <button className="text-accent underline" onClick={() => setReviewing(reviewing === f.id ? null : f.id)}>
              {reviewing === f.id ? 'Close' : 'Review'}
            </button>
            <button className="text-accent underline" disabled={busyId === f.id} onClick={() => archiveFinding(f.id)}>
              Archive
            </button>
          </div>

          {f.affected_url && (
            <p className="mt-1 font-mono text-xs break-all">
              {f.affected_url}
              {f.affected_parameter ? ` · param: ${f.affected_parameter}` : ''}
            </p>
          )}
          {f.description && <p className="mt-1">{f.description}</p>}
          {f.evidence && <p className="mt-1 text-ink/70 break-words"><b>Evidence:</b> {f.evidence}</p>}
          {f.remediation && <p className="mt-1 text-ink/70"><b>Scanner remediation:</b> {f.remediation}</p>}

          {recreating === f.id && (
            <WalkthroughPanel finding={f} fallbackOrigin={targetOrigin} />
          )}

          {analyzing === f.id && (
            <p className="mt-2 border border-line bg-surface px-3 py-2 text-xs">AI is analyzing this finding…</p>
          )}

          {f.ai_explanation && analyzing !== f.id && (
            <AiPanel finding={f} notes={aiNotes[f.id]} />
          )}

          {reviewing === f.id && (
            <ReviewPanel findingId={f.id} reload={reload} setError={setError} />
          )}
        </div>
      ))}

      {filtered.length > limit && (
        <div className="flex justify-center pt-2">
          <button
            className="text-button border border-line bg-surface px-4 py-2"
            onClick={() => setLimit((n) => n + PAGE_SIZE)}
          >
            Show more findings ({filtered.length - limit} remaining)
          </button>
        </div>
      )}
    </Section>
  );
}
