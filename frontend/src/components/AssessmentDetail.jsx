import { useCallback, useEffect, useMemo, useState } from 'react';
import { api, downloadReport } from '../api.js';
import { Badge, btnCls, btnGhostCls, ErrorMsg, inputCls } from './ui.jsx';
import { AiPanel, ArchiveIcon, CancelIcon, ChevronIcon, FindingRow, Pagination, RestoreIcon, ReviewPanel, SEVERITIES, WalkthroughPanel } from './FindingPanels.jsx';
import { useConfirm } from './ConfirmDialog.jsx';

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

/* -------------------------------------------------------------------------- */
/*  Dashboard overview                                                        */
/* -------------------------------------------------------------------------- */

function DashboardSection({ dashboard, scans, findings, targets }) {
  const pending = dashboard.byStatus.open || 0;
  const confirmed = dashboard.byStatus.confirmed || 0;
  const rejected = dashboard.byStatus.false_positive || 0;
  const mitigated = dashboard.byStatus.mitigated || 0;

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
            <div><strong>{mitigated}</strong><span>Mitigated</span></div>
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
        <div className="mt-2 space-y-2 text-xs">
          {error && <p className="text-red-600">{error}</p>}
          {data?.tool_runs?.length ? (
            <ToolRunTimeline runs={data.tool_runs} compact />
          ) : (
            <p className="text-ink/60">No tool execution records were returned.</p>
          )}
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

/* -------------------------------------------------------------------------- */
/*  Reports                                                                   */
/* -------------------------------------------------------------------------- */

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

/* -------------------------------------------------------------------------- */
/*  Tool-run timeline (shared)                                                */
/* -------------------------------------------------------------------------- */

function ToolRunTimeline({ runs, compact = false }) {
  if (!runs?.length) return null;
  return (
    <ol className="tool-timeline">
      {runs.map((run, idx) => (
        <li className="tool-step" key={run.id}>
          <span className="tool-step-marker" aria-hidden="true">{idx + 1}</span>
          <div className="tool-step-body">
            <div className="tool-step-head">
              <b>{run.tool_name}</b>
              <Badge value={run.status} />
              <span className="tool-step-meta">
                {run.progress_pct != null && <span>{run.progress_pct}%</span>}
                {run.duration_ms != null && <span>{(run.duration_ms / 1000).toFixed(1)}s</span>}
                {run.tool_version && <span className="font-mono">v{run.tool_version}</span>}
              </span>
            </div>

            <div className="tool-step-times">
              <span>Started {run.started_at ? new Date(run.started_at).toLocaleTimeString() : '—'}</span>
              <span>·</span>
              <span>Finished {run.completed_at ? new Date(run.completed_at).toLocaleTimeString() : '—'}</span>
            </div>

            {run.command_config && (
              <p className="tool-step-config"><b>Workflow:</b> {run.command_config}</p>
            )}

            {run.error_message && (
              <p className="text-red-600">{run.error_message}</p>
            )}

            {!compact && run.stdout_text && (
              <details>
                <summary>Stdout</summary>
                <pre className="whitespace-pre-wrap max-h-48 overflow-auto">{run.stdout_text}</pre>
              </details>
            )}
            {!compact && run.stderr_text && (
              <details>
                <summary>Stderr</summary>
                <pre className="whitespace-pre-wrap max-h-48 overflow-auto">{run.stderr_text}</pre>
              </details>
            )}
            {!compact && run.parsed_results && (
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
        </li>
      ))}
    </ol>
  );
}

/* -------------------------------------------------------------------------- */
/*  Scans                                                                     */
/* -------------------------------------------------------------------------- */

function Scans({ assessmentId, targets, scans, reload, setError }) {
  const confirm = useConfirm();
  const [scanner, setScanner] = useState('all');
  const [expandedScan, setExpandedScan] = useState(null);
  const [scanDetails, setScanDetails] = useState({});
  const [scanArchiveView, setScanArchiveView] = useState(false);
  const [targetStatus, setTargetStatus] = useState(null);
  const [starting, setStarting] = useState(false);
  const [scanList, setScanList] = useState(scans);

  const checkTargetStatus = useCallback(() => {
    api('/targets/status')
      .then(setTargetStatus)
      .catch((e) => setTargetStatus({ status: 'unreachable', error: e.message }));
  }, []);

  useEffect(() => {
    checkTargetStatus();
  }, [checkTargetStatus]);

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

  async function archiveScan(scan) {
    const isArchiving = !scanArchiveView;
    const ok = await confirm({
      title: isArchiving ? 'Archive scan run?' : 'Restore scan run?',
      message: `${isArchiving ? 'Archive' : 'Restore'} scan #${scan.id} (${scan.scanner_type})?`,
      detail: isArchiving
        ? 'The scan and its evidence will be retained but removed from the active list.'
        : 'The scan will be returned to the active scan list.',
      confirmLabel: isArchiving ? 'Archive' : 'Restore',
      destructive: isArchiving,
    });
    if (!ok) return;

    try {
      await api(`/scans/${scan.id}/${isArchiving ? 'archive' : 'restore'}`, { method: 'POST' });
      setScanList((prev) => prev.filter((x) => x.id !== scan.id));
      reload();
    } catch (e) {
      setError(e.message);
    }
  }

  async function cancelScan(scanId) {
    const ok = await confirm({
      title: 'Cancel running scan?',
      message: `Cancel scan #${scanId}?`,
      detail: 'The scan will stop and any partial results already recorded will be preserved.',
      confirmLabel: 'Cancel scan',
      cancelLabel: 'Keep running',
      destructive: true,
    });
    if (!ok) return;

    try {
      await api(`/scans/${scanId}/cancel`, { method: 'POST' });
      reload();
    } catch (e) {
      setError(e.message);
    }
  }

  async function toggleDetails(id) {
    if (expandedScan === id) {
      setExpandedScan(null);
      return;
    }
    setExpandedScan(id);
    if (scanDetails[id] && !scanDetails[id].loading) return;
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
    if (!targets.length) {
      setError('No configured DVWA target is linked to this assessment.');
      return;
    }
    setStarting(true);
    try {
      await api('/scans', {
        method: 'POST',
        body: {
          assessment_id: assessmentId,
          target_id: Number(targets[0].id),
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

  const targetReachable = targetStatus?.status === 'reachable';
  const startDisabled = targets.length === 0 || starting || !targetReachable;
  const startTitle =
    targets.length === 0
      ? 'No configured target is linked to this assessment'
      : targetStatus?.status === 'unreachable'
        ? 'Target is unreachable — check that the DVWA container is running'
        : targetStatus?.status === 'invalid_scope'
          ? 'Configured target is out of scope'
          : !targetReachable
            ? 'Checking target reachability…'
            : undefined;

  return (
    <div className="space-y-6">
      <section className="panel">
        <div className="panel-heading">
          <div>
            <h2>Start a scan</h2>
            <p>
              Configured DVWA target:{' '}
              <span className="font-mono">{targets[0]?.target_url || 'DVWA target not configured'}</span>
            </p>
          </div>
          <div className="flex items-center gap-3">
            <span
              className="target-status-pill"
              title={
                targetStatus?.error
                  ? targetStatus.error
                  : targetStatus?.checked_at
                    ? `Checked ${new Date(targetStatus.checked_at).toLocaleTimeString()}`
                    : 'Checking DVWA reachability'
              }
            >
              <span
                className={
                  targetStatus?.status === 'reachable'
                    ? 'scope-dot scope-dot-ok'
                    : targetStatus?.status === 'unreachable' || targetStatus?.status === 'invalid_scope'
                      ? 'scope-dot scope-dot-err'
                      : 'scope-dot scope-dot-pending'
                }
              />
              <span>
                {targetStatus?.status === 'reachable'
                  ? `Target reachable${targetStatus?.http_status ? ` · HTTP ${targetStatus.http_status}` : ''}`
                  : targetStatus?.status === 'unreachable' || targetStatus?.status === 'invalid_scope'
                    ? 'Target unreachable'
                    : 'Checking target…'}
              </span>
            </span>
            <button type="button" className="text-button" onClick={checkTargetStatus} title="Refresh target reachability">
              ↻
            </button>
          </div>
        </div>

        <div className="p-4 space-y-4">
          {targetStatus?.status === 'unreachable' && (
            <div className="notice notice-warning text-xs">
              <b>DVWA target appears unreachable:</b> {targetStatus.error || 'Check that the Docker dvwa container is running.'}
            </div>
          )}

          {targets.length === 0 && (
            <p className="text-sm text-ink/60">
              The configured DVWA target is not linked. Reopen or recreate the assessment after checking DVWA configuration.
            </p>
          )}

          <form onSubmit={add} className="flex flex-wrap items-end gap-3">
            <label className="block text-sm">
              <span className="mb-1 block font-semibold">Scanner</span>
              <select
                className={`${inputCls} !w-auto`}
                value={scanner}
                onChange={(e) => setScanner(e.target.value)}
              >
                <option value="all">All Scanners (Nmap + DNS, Nikto, OWASP ZAP)</option>
                <option value="nmap_dns">Nmap + DNS Enumeration</option>
                <option value="nikto">Nikto Web Server Checks</option>
                <option value="zap">OWASP ZAP</option>
              </select>
            </label>
            <button
              className={btnCls}
              disabled={startDisabled}
              title={startTitle}
            >
              {starting ? 'Starting…' : 'Start scan'}
            </button>
          </form>

          {!startDisabled && !targetReachable && targets.length > 0 && (
            <p className="text-xs text-ink/60">
              Start scan is disabled until the target is reachable. Use ↻ above to re-check.
            </p>
          )}
          {startDisabled && targets.length > 0 && !targetReachable && (
            <p className="text-xs text-ink/60">
              Start scan is disabled until the target is reachable. Use ↻ above to re-check after starting DVWA.
            </p>
          )}

          <details className="text-sm">
            <summary className="cursor-pointer font-semibold">Tool information and limitations</summary>
            <div className="mt-2 space-y-2 text-ink/80">
              <p><b>All Scanners:</b> runs Nmap + DNS, Nikto, and OWASP ZAP sequentially in one scan so they do not overload DVWA or ZAP concurrently.</p>
              <p><b>Nmap:</b> identifies open ports and service/version details; service detection may be incomplete or inaccurate.</p>
              <p><b>DNS Enumeration:</b> resolves the configured hostname to address records; it does not perform broad third-party domain enumeration.</p>
              <p><b>Nikto:</b> checks web-server configuration and common exposed resources; findings are indicators that require manual verification.</p>
              <p><b>OWASP ZAP:</b> spiders and checks DVWA using its API and configured authentication; scans may miss vulnerabilities and active checks can modify test data.</p>
            </div>
          </details>
        </div>
      </section>

      <section className="panel">
        <div className="panel-heading">
          <div>
            <h2>{scanArchiveView ? 'Archived scan runs' : 'Scan activity'}</h2>
            <p>
              {scanArchiveView
                ? 'Restore an archived run to bring it back into the active list.'
                : 'Live status, timing, and per-tool execution order.'}
            </p>
          </div>
          <div className="flex items-center gap-3">
            <span className="record-count">{scanList.length} runs</span>
            <button
              className="text-button"
              onClick={() => {
                setExpandedScan(null);
                setScanArchiveView((v) => !v);
              }}
            >
              {scanArchiveView ? 'Show active scans' : 'View archived scans'}
            </button>
          </div>
        </div>

        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th style={{ width: '44px' }} aria-label="Expand" />
                <th>Scan</th>
                <th>Target</th>
                <th>Status</th>
                <th>Timing</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {scanList.map((s) => {
                const isOpen = expandedScan === s.id;
                const isLive = ['queued', 'running'].includes(s.status);
                return (
                  <FragmentRow
                    key={s.id}
                    scan={s}
                    isOpen={isOpen}
                    isLive={isLive}
                    archiveView={scanArchiveView}
                    onToggle={() => toggleDetails(s.id)}
                    onCancel={() => cancelScan(s.id)}
                    onArchive={() => archiveScan(s)}
                    detail={scanDetails[s.id]}
                  />
                );
              })}
              {!scanList.length && (
                <tr>
                  <td colSpan="6" className="empty-cell">
                    No {scanArchiveView ? 'archived' : 'active'} scans.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

function FragmentRow({ scan, isOpen, isLive, archiveView, onToggle, onCancel, onArchive, detail }) {
  return (
    <>
      <tr className={isOpen ? 'is-open' : undefined}>
        <td>
          <button
            type="button"
            className="icon-action-btn"
            onClick={onToggle}
            aria-label={isOpen ? `Hide details for scan ${scan.id}` : `Show details for scan ${scan.id}`}
            title={isOpen ? 'Hide details' : 'Show details'}
          >
            <ChevronIcon open={isOpen} />
          </button>
        </td>
        <td className="primary-cell">
          #{scan.id} · {scan.scanner_type}
          {scan.error_message && scan.status === 'failed' && (
            <div className="text-xs text-red-700">{scan.error_message}</div>
          )}
        </td>
        <td className="break-all font-mono text-xs">{scan.target_url}</td>
        <td>
          <Badge value={scan.status} />
          {isLive && (
            <span className="ml-2 text-xs text-ink/60">{scan.progress_pct ?? 0}%</span>
          )}
        </td>
        <td>
          {scan.started_at ? new Date(scan.started_at).toLocaleString() : 'Not started'}
          {scan.completed_at && (
            <div className="text-xs text-ink/50">
              Ended {new Date(scan.completed_at).toLocaleTimeString()}
            </div>
          )}
          {scan.duration_ms != null && (
            <div className="text-xs text-ink/50">{(scan.duration_ms / 1000).toFixed(1)}s</div>
          )}
        </td>
        <td>
          <div className="flex items-center gap-1.5">
            {!archiveView && isLive && (
              <button
                type="button"
                className="icon-action-btn"
                onClick={onCancel}
                title="Cancel scan"
                aria-label={`Cancel scan ${scan.id}`}
              >
                <CancelIcon />
              </button>
            )}
            <button
              type="button"
              className="icon-action-btn"
              onClick={onArchive}
              title={archiveView ? 'Restore scan' : 'Archive scan'}
              aria-label={`${archiveView ? 'Restore' : 'Archive'} scan ${scan.id}`}
            >
              {archiveView ? <RestoreIcon /> : <ArchiveIcon />}
            </button>
          </div>
        </td>
      </tr>

      {isOpen && (
        <tr className="detail-row">
          <td colSpan="6">
            <div className="space-y-3 text-sm">
              {detail?.loading && <p>Loading execution details…</p>}
              {detail?.error && (
                <p className="text-red-600">Error loading details: {detail.error}</p>
              )}

              {detail?.tool_runs?.length ? (
                <ToolRunTimeline runs={detail.tool_runs} />
              ) : (
                detail && !detail.loading && !detail.error && (
                  <p className="text-ink/60">No tool execution records were returned.</p>
                )
              )}
            </div>
          </td>
        </tr>
      )}
    </>
  );
}

/* -------------------------------------------------------------------------- */
/*  Findings                                                                  */
/* -------------------------------------------------------------------------- */

function Findings({ scans, findings, targetOrigin, reload, setError }) {
  const confirm = useConfirm();
  const empty = { scan_id: '', title: '', severity: 'info', affected_url: '', description: '', evidence: '', remediation: '' };
  const [form, setForm] = useState(empty);
  const [showManualForm, setShowManualForm] = useState(false);
  const [expandedId, setExpandedId] = useState(null);
  const [reviewing, setReviewing] = useState(null);
  const [analyzing, setAnalyzing] = useState(null);
  const [busyId, setBusyId] = useState(null);
  const [aiNotes, setAiNotes] = useState({});
  const [recreating, setRecreating] = useState(null);
  const [search, setSearch] = useState('');
  const [sevFilter, setSevFilter] = useState('all');
  const [statusFilter, setStatusFilter] = useState('all');
  const [sourceFilter, setSourceFilter] = useState('all');
  const [page, setPage] = useState(1);

  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });

  async function add(e) {
    e.preventDefault();
    try {
      await api('/findings', { method: 'POST', body: { ...form, scan_id: Number(form.scan_id) } });
      setForm(empty);
      setShowManualForm(false);
      reload();
    } catch (err) {
      setError(err.message);
    }
  }

  async function analyze(fid) {
    setExpandedId(fid);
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
    const ok = await confirm({
      title: 'Archive finding?',
      message: 'Archive this finding?',
      detail: 'It will be removed from the active findings list but its review history and audit trail will be preserved.',
      confirmLabel: 'Archive',
      destructive: true,
    });
    if (!ok) return;

    setBusyId(fid);
    try {
      await api(`/findings/${fid}/archive`, { method: 'POST' });
      if (expandedId === fid) setExpandedId(null);
      reload();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusyId(null);
    }
  }

  function toggleRowPanel(fid, currentPanel, setter) {
    setExpandedId(fid);
    setter(currentPanel === fid ? null : fid);
  }

  const sources = useMemo(() => {
    const set = new Set(findings.map((f) => f.source_tool || f.scanner_type || 'Scan').filter(Boolean));
    return Array.from(set).sort();
  }, [findings]);

  const filtered = useMemo(() => {
    const term = search.trim().toLowerCase();
    return findings.filter((f) => {
      if (sevFilter !== 'all' && f.severity !== sevFilter) return false;
      if (statusFilter !== 'all' && f.status !== statusFilter) return false;
      const src = f.source_tool || f.scanner_type || 'Scan';
      if (sourceFilter !== 'all' && src !== sourceFilter) return false;
      if (!term) return true;
      return `${f.title || ''} ${f.affected_url || ''} ${f.affected_parameter || ''} ${f.description || ''} ${src}`
        .toLowerCase()
        .includes(term);
    });
  }, [findings, search, sevFilter, statusFilter, sourceFilter]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const visible = filtered.slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE);

  function handlePageChange(next) {
    setPage(next);
    setExpandedId(null);
  }

  return (
    <div className="space-y-6">
      {showManualForm && scans.length > 0 && (
        <section className="panel">
          <div className="panel-heading">
            <div>
              <h2>Add manual finding</h2>
              <p>Record an observation verified manually against an in-scope DVWA scan.</p>
            </div>
            <button type="button" className="text-button" onClick={() => setShowManualForm(false)}>
              Close
            </button>
          </div>
          <form onSubmit={add} className="grid gap-3 p-4 md:grid-cols-3">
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
            <button className={btnCls}>Save finding</button>
          </form>
        </section>
      )}

      <section className="panel">
        <div className="panel-heading">
          <div>
            <h2>Assessment findings</h2>
            <p>Expand any row to inspect the full description, captured evidence, AI triage, walkthrough, and verification controls.</p>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <span className="record-count">{filtered.length} of {findings.length} findings</span>
            {scans.length > 0 && (
              <button
                type="button"
                className={btnCls}
                onClick={() => setShowManualForm((v) => !v)}
              >
                {showManualForm ? 'Hide manual form' : '+ Add manual finding'}
              </button>
            )}
          </div>
        </div>

        <div className="flex flex-wrap gap-2 items-center p-4 border-b border-line bg-canvas/40">
          <input
            className={`${inputCls} !w-64`}
            placeholder="Search title, URL, parameter…"
            value={search}
            onChange={(e) => { setSearch(e.target.value); setPage(1); }}
          />
          <select
            className={`${inputCls} !w-auto`}
            value={sevFilter}
            onChange={(e) => { setSevFilter(e.target.value); setPage(1); }}
          >
            <option value="all">All severities</option>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {s === 'info' ? 'Informational' : s[0].toUpperCase() + s.slice(1)}
              </option>
            ))}
          </select>
          <select
            className={`${inputCls} !w-auto`}
            value={statusFilter}
            onChange={(e) => { setStatusFilter(e.target.value); setPage(1); }}
          >
            <option value="all">All statuses</option>
            <option value="open">Pending Review</option>
            <option value="confirmed">Confirmed</option>
            <option value="false_positive">Rejected</option>
            <option value="mitigated">Mitigated</option>
          </select>
          <select
            className={`${inputCls} !w-auto`}
            value={sourceFilter}
            onChange={(e) => { setSourceFilter(e.target.value); setPage(1); }}
          >
            <option value="all">All sources</option>
            {sources.map((src) => (
              <option key={src} value={src}>{src}</option>
            ))}
          </select>
        </div>

        <Pagination
          position="top"
          page={safePage}
          totalPages={totalPages}
          totalItems={filtered.length}
          pageSize={PAGE_SIZE}
          onPageChange={handlePageChange}
        />

        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th style={{ width: '44px' }} aria-label="Expand" />
                <th>Finding</th>
                <th>Severity</th>
                <th>Status</th>
                <th>Source</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {visible.map((f) => (
                <FindingRow
                  key={f.id}
                  finding={f}
                  isOpen={expandedId === f.id}
                  analyzing={analyzing === f.id}
                  busy={busyId === f.id}
                  showWalkthrough={recreating === f.id}
                  showReview={reviewing === f.id}
                  aiNotes={aiNotes[f.id]}
                  targetOrigin={targetOrigin}
                  onToggle={() => setExpandedId(expandedId === f.id ? null : f.id)}
                  onAnalyze={() => analyze(f.id)}
                  onWalkthrough={() => toggleRowPanel(f.id, recreating, setRecreating)}
                  onReview={() => toggleRowPanel(f.id, reviewing, setReviewing)}
                  onArchive={() => archiveFinding(f.id)}
                  reload={reload}
                  setError={setError}
                />
              ))}
              {filtered.length === 0 && (
                <tr>
                  <td colSpan="6" className="empty-cell">
                    {findings.length ? 'No findings match the current filter.' : 'No findings recorded yet.'}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        <Pagination
          position="bottom"
          page={safePage}
          totalPages={totalPages}
          totalItems={filtered.length}
          pageSize={PAGE_SIZE}
          onPageChange={handlePageChange}
        />
      </section>
    </div>
  );
}