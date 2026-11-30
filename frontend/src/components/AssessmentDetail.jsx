import { useCallback, useEffect, useState } from 'react';
import { api, downloadReport } from '../api.js';
import { Badge, btnCls, btnGhostCls, ErrorMsg, Field, inputCls } from './ui.jsx';

const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];
const DECISIONS = ['confirmed', 'false_positive', 'needs_retest', 'mitigated'];

function parseStoredList(value) {
  if (Array.isArray(value)) return value;
  if (!value) return [];
  try {
    const parsed = JSON.parse(value);
    return Array.isArray(parsed) ? parsed : [String(parsed)];
  } catch {
    return String(value).split(/\r?\n/).map((item) => item.trim()).filter(Boolean);
  }
}

function getDvwaModuleUrl(finding) {
  const allowedHosts = new Set(['localhost', '127.0.0.1', 'dvwa']);
  if (finding.affected_url) {
    try {
      const candidate = new URL(finding.affected_url);
      if (['http:', 'https:'].includes(candidate.protocol) && allowedHosts.has(candidate.hostname.toLowerCase())) {
        if (candidate.hostname.toLowerCase() === 'dvwa') {
          return `http://localhost:8080${candidate.pathname}${candidate.search}${candidate.hash}`;
        }
        return candidate.toString();
      }
    } catch {
      // The affected location may be a host:port or a path, so use the known local DVWA base below.
    }
  }
  const text = `${finding.title || ''} ${finding.category || ''}`.toLowerCase();
  const modulePath =
    /sql.?injection|sqli/.test(text) ? '/vulnerabilities/sqli/' :
    /reflected.?xss/.test(text) ? '/vulnerabilities/xss_r/' :
    /stored.?xss/.test(text) ? '/vulnerabilities/xss_s/' :
    /xss|cross.?site/.test(text) ? '/vulnerabilities/xss_r/' :
    /command.?injection/.test(text) ? '/vulnerabilities/exec/' :
    /file.?inclusion|lfi|rfi/.test(text) ? '/vulnerabilities/fi/' :
    /file.?upload/.test(text) ? '/vulnerabilities/upload/' :
    /csrf/.test(text) ? '/vulnerabilities/csrf/' :
    /brute.?force|login/.test(text) ? '/vulnerabilities/brute/' :
    /weak.?session|session.?id/.test(text) ? '/vulnerabilities/weak_id/' :
    '';
  return modulePath ? `http://localhost:8080${modulePath}` : '';
}

export default function AssessmentDetail({ assessment, section = 'dashboard' }) {
  const id = assessment.id;
  const [targets, setTargets] = useState([]);
  const [scans, setScans] = useState([]);
  const [findings, setFindings] = useState([]);
  const [dashboard, setDashboard] = useState(null);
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
    }
  }, [id]);

  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    if (!scans.some(scan => ['queued','running'].includes(scan.status))) return;
    const timer = window.setInterval(load, 3000);
    return () => window.clearInterval(timer);
  }, [scans, load]);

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
      {section === 'assessment-findings' && <Findings scans={scans} findings={findings} reload={load} setError={setError} />}
      {section === 'assessment-reports' && <Reports assessment={assessment} findings={findings} onExport={() => downloadReport(id).catch(e => setError(e.message))} />}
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
        <Summary label="Recorded scans" value={scans.length} detail="Nmap, DNS, ZAP or manual" />
        <Summary label="Total findings" value={dashboard.totalFindings} detail="Imported and manual observations" />
        <Summary label="Awaiting review" value={pending} detail="Requires assessor decision" />
      </div>
      <div className="dashboard-columns">
        <section className="panel">
          <div className="panel-heading"><div><h2>Findings by severity</h2><p>Current severity assigned to each finding.</p></div></div>
          <div className="severity-list">
            {Object.entries(dashboard.bySeverity).map(([key, value]) => <div className="severity-row" key={key}>
              <span className={`severity-dot sev-${key}`} /><span className="severity-name">{key === 'info' ? 'Informational' : key[0].toUpperCase() + key.slice(1)}</span><strong>{value}</strong>
              <div className="severity-track"><i style={{ width: `${dashboard.totalFindings ? value / dashboard.totalFindings * 100 : 0}%` }} /></div>
            </div>)}
          </div>
        </section>
        <section className="panel">
          <div className="panel-heading"><div><h2>Verification progress</h2><p>Human review determines the final status.</p></div></div>
          <div className="verification-summary">
            <div><strong>{pending}</strong><span>Pending review</span></div>
            <div><strong>{confirmed}</strong><span>Confirmed</span></div>
            <div><strong>{rejected}</strong><span>Rejected</span></div>
          </div>
          <div className="workflow-note"><b>Human decision required</b><p>AI analysis is advisory. Only findings confirmed by an assessor are included in the final PDF report.</p></div>
        </section>
      </div>
      <section className="panel">
        <div className="panel-heading"><div><h2>Recent findings</h2><p>Latest observations from this assessment.</p></div></div>
        <div className="table-wrap"><table className="data-table"><thead><tr><th>Finding</th><th>Severity</th><th>Status</th><th>Source</th></tr></thead><tbody>
          {findings.slice(0, 8).map(f => <tr key={f.id}><td className="primary-cell">{f.title}</td><td><Badge kind="severity" value={f.severity} /></td><td><Badge value={f.status} /></td><td>{f.scanner_type || 'Recorded finding'}</td></tr>)}
          {!findings.length && <tr><td colSpan="4" className="empty-cell">No findings recorded for this assessment.</td></tr>}
        </tbody></table></div>
      </section>
      <section className="panel">
        <div className="panel-heading"><div><h2>Scan activity</h2><p>Execution status of reconnaissance and web application scans.</p></div></div>
        <div className="table-wrap"><table className="data-table"><thead><tr><th>Scan</th><th>Target</th><th>Status</th><th>Started</th></tr></thead><tbody>
          {scans.slice(0, 8).map(scan => <tr key={scan.id}><td className="primary-cell">#{scan.id} · {scan.scanner_type}<ScanLog scanId={scan.id}/></td><td>{scan.target_url}</td><td><Badge value={scan.status} /></td><td>{scan.started_at ? new Date(scan.started_at).toLocaleString() : '—'}{scan.completed_at&&<div className="text-xs text-ink/50">Ended {new Date(scan.completed_at).toLocaleTimeString()}</div>}{scan.duration_ms!=null&&<div className="text-xs text-ink/50">{scan.duration_ms} ms</div>}</td></tr>)}
          {!scans.length && <tr><td colSpan="4" className="empty-cell">No scans have been started for this assessment.</td></tr>}
        </tbody></table></div>
      </section>
    </>
  );
}

function ScanLog({scanId}){const [open,setOpen]=useState(false),[data,setData]=useState(null),[error,setError]=useState('');async function toggle(){const next=!open;setOpen(next);if(next&&!data){try{setData(await api(`/scans/${scanId}/details`))}catch(e){setError(e.message)}}}return <div className="mt-1"><button className="text-button text-xs" onClick={toggle}>{open?'Hide execution details':'Execution details'}</button>{open&&<div className="mt-1 max-w-xl whitespace-normal text-xs space-y-1">{error&&<p>{error}</p>}{data?.tool_runs?.map(r=><div className="border border-line p-2" key={r.id}><b>{r.tool_name}</b> · {r.status} · {r.duration_ms??'—'} ms{r.error_message&&<p className="text-red-600">{r.error_message}</p>}{r.stdout_text&&<details><summary>Output</summary><pre className="max-h-36 overflow-auto whitespace-pre-wrap">{r.stdout_text}</pre></details>}{r.stderr_text&&<details><summary>Error output</summary><pre className="max-h-36 overflow-auto whitespace-pre-wrap">{r.stderr_text}</pre></details>}</div>)}</div>}</div>}

function Summary({ label, value, detail }) {
  return <div className="summary-item"><span>{label}</span><strong>{value}</strong><small>{detail}</small></div>;
}

function Reports({ assessment, findings, onExport }) {
  const confirmed = findings.filter(f => f.status === 'confirmed');
  return <section className="panel">
    <div className="panel-heading"><div><h2>Security assessment report</h2><p>{assessment.name}</p></div><button className={btnCls} onClick={onExport}>Export PDF</button></div>
    <div className="report-summary">
      <div><span>Confirmed findings</span><strong>{confirmed.length}</strong></div>
      <div><span>Excluded from report</span><strong>{findings.length - confirmed.length}</strong></div>
    </div>
    <p className="helper-text">The PDF contains confirmed findings only, including available explanations, evidence, severity, and remediation. Pending and rejected findings are excluded.</p>
    <h3 className="subheading">Included findings</h3>
    {confirmed.length ? confirmed.map(f => <div className="report-finding" key={f.id}><Badge kind="severity" value={f.severity} /><strong>{f.title}</strong><span>{f.affected_url || 'No affected URL recorded'}</span></div>) : <p className="empty-cell">No confirmed findings are available for export.</p>}
  </section>;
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
  useEffect(() => { api('/targets/status').then(setTargetStatus).catch(e=>setError(e.message)); }, []);
  const [scanList, setScanList] = useState(scans);
  useEffect(() => { setScanList(scans); }, [scans]);
  useEffect(() => { if (scanArchiveView) api(`/scans?assessment_id=${assessmentId}&archived=1`).then(setScanList).catch(e=>setError(e.message)); else setScanList(scans); }, [scanArchiveView, assessmentId, scans]);
  async function archiveScan(scan) { try { await api(`/scans/${scan.id}/${scanArchiveView?'restore':'archive'}`, {method:'POST'}); if(scanArchiveView) setScanList(prev=>prev.filter(x=>x.id!==scan.id)); else setScanList(prev=>prev.filter(x=>x.id!==scan.id)); reload(); } catch(e){setError(e.message);} }
  useEffect(() => { if (!targetId && targets.length) setTargetId(String(targets[0].id)); }, [targets, targetId]);

  async function showDetails(id) {
    if (expandedScan === id) {
      setExpandedScan(null);
      return;
    }

    setExpandedScan(id);

    setScanDetails((prev) => ({
      ...prev,
      [id]: { loading: true },
    }));

    try {
      const detail = await api(`/scans/${id}/details`);

      setScanDetails((prev) => ({
        ...prev,
        [id]: {
          ...detail,
          loading: false,
          error: null,
        },
      }));
    } catch (err) {
      setScanDetails((prev) => ({
        ...prev,
        [id]: {
          loading: false,
          error: err.message,
        },
      }));
    }
  }

  useEffect(() => {
    if (!expandedScan || !scans.some(scan => scan.id===expandedScan && ['queued','running'].includes(scan.status))) return;
    const timer = window.setInterval(() => api(`/scans/${expandedScan}/details`).then(detail=>setScanDetails(prev=>({...prev,[expandedScan]:{...detail,loading:false,error:null}}))).catch((err)=>setScanDetails(prev=>({...prev,[expandedScan]:{loading:false,error:err.message}}))), 3000);
    return () => window.clearInterval(timer);
  }, [expandedScan, scans]);

  async function add(e) {
    e.preventDefault();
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
    }
  }

  return (
    <Section title="Assessment activity">
      <p className="helper-text !mx-0">Run tools only against the configured DVWA instance. Each tool run saves its configuration, timestamps, duration, progress, version when available, raw output, parsed results, and error output in Tool details.</p>
      <details className="panel p-3 text-sm"><summary className="font-semibold cursor-pointer">Tool information and limitations</summary><div className="mt-2 space-y-2"><p><b>Nmap:</b> identifies open ports and service/version details; service detection may be incomplete or inaccurate.</p><p><b>DNS Enumeration:</b> resolves the configured hostname to address records; it does not perform broad third-party domain enumeration.</p><p><b>OWASP ZAP:</b> spiders and checks DVWA using its API and configured authentication; scans may miss vulnerabilities and active checks can modify test data.</p><p><b>Nikto:</b> checks web-server configuration and common exposed resources; findings are indicators that require manual verification.</p><p><b>Tool evidence:</b> expand a scan and its Tool details to inspect each tool's configuration, progress, duration, stdout/stderr, parsed results, and any errors. A queued status means the scan record was created and is waiting to begin; it is not proof the tool has run.</p></div></details>
      <div className="border border-line p-3 text-sm"><b>Configured DVWA target:</b> {targets[0]?.target_url || 'Loading target…'} <span className="ml-2">{targetStatus?.status==='reachable'?'Reachable':targetStatus?.status==='unreachable'?'Unreachable':'Checking…'}</span>{targetStatus?.http_status&&<span> · HTTP {targetStatus.http_status}</span>}{targetStatus?.error&&<p className="text-amber-700">{targetStatus.error}</p>}</div>
      {targets.length === 0 && <p className="text-sm text-ink/60">The configured DVWA target is not linked. Reopen or recreate the assessment after checking DVWA configuration.</p>}
      <form onSubmit={add} className="flex flex-wrap items-end gap-3">
        <div className="min-w-64 border border-line bg-surface px-3 py-2 text-sm">
          <span className="block text-xs text-ink/60">Fixed assessment target</span>
          <strong className="font-mono">{targets[0]?.target_url || 'DVWA target not configured'}</strong>
        </div>
        <select className={`${inputCls} !w-auto`} value={scanner} onChange={(e) => setScanner(e.target.value)}><option value="nmap_dns">Nmap + DNS Enumeration</option><option value="zap">OWASP ZAP</option><option value="nikto">Nikto Web Server Checks</option></select>
        <button className={btnGhostCls} disabled={targets.length === 0}>
          Start scan
        </button>
      </form>
      <div className="flex justify-between items-center mt-3"><b>{scanArchiveView?'Archived scan runs':'Scan activity'}</b><button className="text-button" onClick={()=>setScanArchiveView(v=>!v)}>{scanArchiveView?'Show active scans':'View archived scans'}</button></div>
      <ul className="text-sm">
        {scanList.map((s) => (
          <li key={s.id} className="border-b border-line py-2">
            <div className="flex flex-wrap items-center gap-2">Scan #{s.id} — {s.scanner_type} on <span className="font-mono text-xs">{s.target_url}</span> <Badge value={s.status} /><button className="text-button" onClick={() => showDetails(s.id)}>{expandedScan===s.id?'Hide tool details':'Tool details'}</button><button className="text-button" onClick={()=>archiveScan(s)}>{scanArchiveView?'Restore':'Archive'}</button></div>
           {expandedScan === s.id && (
  <div className="mt-2 border-l-2 border-line pl-3 text-xs space-y-3">

    {scanDetails[s.id]?.loading && (
      <p>Loading execution details…</p>
    )}

    {scanDetails[s.id]?.error && (
      <p className="text-red-600">
        Error loading details: {scanDetails[s.id].error}
      </p>
    )}

    {scanDetails[s.id]?.tool_runs?.map((run) => (
      <div key={run.id} className="space-y-1 border-b border-line pb-3">
        <b>{run.tool_name}</b>
        <Badge value={run.status} />

        <p>
          Progress: {run.progress_pct ?? 0}% ·
          Version: {run.tool_version || 'Not recorded'}
        </p>

        <p>
          <b>Workflow/configuration:</b>
          {' '}{run.command_config || 'Not recorded'}
        </p>

        <p>
          Started: {run.started_at
            ? new Date(run.started_at).toLocaleString()
            : '—'}
          {' · '}
          Finished: {run.completed_at
            ? new Date(run.completed_at).toLocaleString()
            : '—'}
          {' · '}
          Duration: {run.duration_ms ?? '—'} ms
        </p>

        {run.error_message && (
          <p className="text-red-600">
            {run.error_message}
          </p>
        )}

        {run.stdout_text && (
          <details>
            <summary>Stdout</summary>
            <pre className="whitespace-pre-wrap max-h-48 overflow-auto">
              {run.stdout_text}
            </pre>
          </details>
        )}

        {run.stderr_text && (
          <details>
            <summary>Stderr</summary>
            <pre className="whitespace-pre-wrap max-h-48 overflow-auto">
              {run.stderr_text}
            </pre>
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
      {scanList.length===0&&<p className="text-sm text-ink/60">No {scanArchiveView?'archived':'active'} scans.</p>}
    </Section>
  );
}

function Findings({ scans, findings, reload, setError }) {
  const empty = { scan_id: '', title: '', severity: 'info', affected_url: '', description: '', evidence: '', remediation: '' };
  const [form, setForm] = useState(empty);
  const [reviewing, setReviewing] = useState(null);
  const [analyzing, setAnalyzing] = useState(null);
  const [aiNotes, setAiNotes] = useState({}); // finding id -> why live AI was unavailable
  const [recreating, setRecreating] = useState(null);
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

  return (
    <Section title="Findings">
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
          <input className={inputCls} placeholder="Affected URL" value={form.affected_url} onChange={set('affected_url')} />
          <input className={inputCls} placeholder="Description" value={form.description} onChange={set('description')} />
          <input className={inputCls} placeholder="Evidence" value={form.evidence} onChange={set('evidence')} />
          <input className={`${inputCls} md:col-span-2`} placeholder="Remediation" value={form.remediation} onChange={set('remediation')} />
          <button className={btnCls}>Add finding</button>
        </form>
      )}
      {findings.length === 0 && <p className="text-sm text-ink/60">No findings yet.</p>}
      {findings.map((f) => (
        <div key={f.id} className="finding-card">
          <div className="flex flex-wrap items-center gap-2">
            <Badge kind="severity" value={f.severity} />
            <Badge value={f.status} />
            <span className="finding-title">{f.title}</span>
            <span className="text-xs text-ink/60">{f.review_count} review(s)</span>
            <button className="ml-auto text-accent underline" disabled={analyzing === f.id} onClick={() => analyze(f.id)}>
              {analyzing === f.id ? 'Analyzing…' : f.ai_explanation ? 'Re-analyze' : 'Analyze with AI'}
            </button>
            <button className="text-accent underline" onClick={() => setRecreating(recreating === f.id ? null : f.id)}>
              {recreating === f.id ? 'Hide reproduction' : 'Recreate vulnerability'}
            </button>
            <button className="text-accent underline" onClick={() => setReviewing(reviewing === f.id ? null : f.id)}>
              {reviewing === f.id ? 'Close' : 'Review'}
            </button>
          </div>
          {f.affected_url && <p className="mt-1 font-mono text-xs">{f.affected_url}</p>}
          {f.description && <p className="mt-1">{f.description}</p>}
          {f.evidence && <p className="mt-1 text-ink/70"><b>Evidence:</b> {f.evidence}</p>}
          {recreating === f.id && <div className="mt-3 border-t border-line pt-3 space-y-2"><h3 className="font-semibold">Vulnerability reproduction guide (DVWA only)</h3><p className="text-sm">Use only the authorized local DVWA instance. The guide uses captured scanner evidence; it does not invent missing payloads.</p>{getDvwaModuleUrl(f) && <a className="inline-flex border border-line px-3 py-2 text-sm font-semibold text-accent hover:bg-surface" href={getDvwaModuleUrl(f)} target="_blank" rel="noopener noreferrer">Open affected DVWA page ↗</a>}<ol className="list-decimal pl-5 text-sm space-y-1"><li>Open the configured DVWA instance and sign in with the authorized test account.</li><li>Open the affected module or endpoint: <code className="break-all">{f.affected_url || 'No affected URL captured'}</code></li><li>Use the recorded request method: <code>{f.http_method || 'Not recorded'}</code>.</li><li>Inspect the field or parameter: <code>{f.affected_parameter || 'Not recorded'}</code>.</li><li>Review the exact captured input: <code className="break-all">{f.payload || 'No payload recorded. Inspect the saved request evidence before attempting reproduction.'}</code></li><li>Compare the response with the expected secure behavior and save the verification result.</li></ol><div className="text-sm space-y-1"><p><b>Why this finding was raised:</b> {f.description || f.ai_explanation || 'The scanner detected behavior requiring manual verification.'}</p><p><b>Request evidence:</b> {f.request_evidence || 'Not captured'}</p><p><b>Response evidence:</b> {f.response_evidence || 'Not captured'}</p><p><b>Raw evidence:</b> {f.evidence || 'Not recorded'}</p><p><b>Fix and retest:</b> {f.ai_remediation || f.remediation || 'Apply the appropriate fix, then rerun the same scan and verify the alert is resolved.'}</p></div></div>}
          {f.remediation && <p className="mt-1 text-ink/70"><b>Remediation:</b> {f.remediation}</p>}
          {analyzing === f.id && (
            <p className="mt-2 border border-line bg-surface px-3 py-2 text-xs">AI is analyzing this finding…</p>
          )}
          {f.ai_explanation && analyzing !== f.id && <AiPanel finding={f} notes={aiNotes[f.id]} />}
          {reviewing === f.id && <Review findingId={f.id} reload={reload} setError={setError} />}
        </div>
      ))}
    </Section>
  );
}

function AiPanel({ finding: f, notes = [] }) {
  const offline = f.ai_model === 'offline-template';
  const steps = String(f.ai_remediation || '')
    .split('\n')
    .map((l) => l.replace(/^\s*\d+[.)]\s*/, '').trim())
    .filter(Boolean);
  const when = f.ai_analyzed_at ? new Date(f.ai_analyzed_at).toLocaleString() : null;

  return (
    <div className="mt-3 border border-accent/40 bg-surface/60">
      <div className="flex flex-wrap items-center gap-2 border-b border-accent/40 bg-accent px-3 py-1.5 text-canvas">
        <span className="text-xs font-semibold uppercase tracking-wide">AI Analysis</span>
        <span className="text-xs opacity-80">suggestion only — assessor must verify</span>
        <span className="ml-auto text-xs opacity-90">
          {offline ? 'Offline template' : f.ai_model || 'model not recorded'}
          {when && ` · ${when}`}
        </span>
      </div>

      <div className="space-y-3 p-3">
        {offline && (
          <p className="border border-amber-500 bg-amber-100 px-2 py-1 text-xs text-black">
            Live AI was not reachable, so this is a built-in template answer, not a model response.
            {notes.length > 0 && <span className="font-mono"> ({notes.join('; ')})</span>}
          </p>
        )}

        <div>
          <p className="field-kicker">AI explanation</p>
          <p className="mt-0.5">{f.ai_explanation}</p>
        </div>

        {f.ai_root_cause && <div><p className="field-kicker">Likely root cause</p><p className="mt-0.5">{f.ai_root_cause}</p></div>}
        <div>
          <p className="field-kicker">Affected location and triggered fields</p>
          <p className="mt-0.5">{f.ai_affected_location || f.affected_url || 'Location not established from evidence'}</p>
          {parseStoredList(f.ai_triggered_fields).length > 0
            ? <ul className="mt-1 list-disc pl-5 text-sm">{parseStoredList(f.ai_triggered_fields).map((field, i) => <li key={i}>{field}</li>)}</ul>
            : <p className="text-sm text-ink/60">No specific triggered field was established.</p>}
        </div>
        {parseStoredList(f.ai_reproduction_steps).length > 0 && <div><p className="field-kicker">AI reproduction guidance</p><ol className="mt-1 list-decimal space-y-1 pl-5 text-sm">{parseStoredList(f.ai_reproduction_steps).map((step, i) => <li key={i}>{step}</li>)}</ol></div>}

        <div className="severity-comparison">
          <span className="field-kicker">Severity comparison</span>
          <span className="flex items-center gap-1 text-xs">
            Recorded <Badge kind="severity" value={f.severity} />
          </span>
          {f.ai_severity && (
            <span className="flex items-center gap-1 text-xs">
              AI suggestion <Badge kind="severity" value={f.ai_severity} />
              {f.ai_severity !== f.severity && <span className="text-ink/60">(differs)</span>}
            </span>
          )}
          {f.ai_confidence && (
            <span className="flex items-center gap-1 text-xs">
              AI confidence: <b>{f.ai_confidence}</b>
            </span>
          )}
        </div>

        {steps.length > 0 && (
          <div>
            <p className="field-kicker">Suggested remediation</p>
            <ol className="mt-0.5 list-decimal space-y-0.5 pl-5">
              {steps.map((t, i) => <li key={i}>{t}</li>)}
            </ol>
          </div>
        )}
      </div>
    </div>
  );
}

function Review({ findingId, reload, setError }) {
  const [reviews, setReviews] = useState([]);
  const [decision, setDecision] = useState('confirmed');
  const [remarks, setRemarks] = useState('');
  const [severity, setSeverity] = useState('');
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      const data = await api(`/findings/${findingId}/reviews`);
      setReviews(Array.isArray(data) ? data : []);
    } catch (err) {
      setError(err.message);
    }
  }, [findingId, setError]);

  useEffect(() => {
    load();
  }, [load]);

  async function submit(e) {
    e.preventDefault();
    if (busy) return;

    setBusy(true);

    try {
      await api(`/findings/${findingId}/reviews`, {
        method: 'POST',
        body: {
          decision,
          remarks: remarks.trim(),
          ...(severity ? { severity } : {}),
        },
      });

      setRemarks('');
      await load();
      await reload();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  const decisionLabels = {
    confirmed: 'Confirm finding',
    false_positive: 'Reject as false positive',
    needs_retest: 'Needs retesting',
    mitigated: 'Mark as mitigated',
  };

  return (
    <div className="review-panel mt-3 space-y-3 border-t border-line pt-3">
      <div>
        <p className="field-kicker">Human verification</p>
        <p className="helper-text">
          Verify the technical evidence before choosing a decision.
          Your decision, notes, and timestamp will be saved.
        </p>
      </div>

      <form onSubmit={submit} className="flex flex-wrap gap-2">
        <select
          className={`${inputCls} !w-auto`}
          value={decision}
          onChange={(e) => setDecision(e.target.value)}
          disabled={busy}
        >
          {DECISIONS.map((d) => (
            <option key={d} value={d}>
              {decisionLabels[d]}
            </option>
          ))}
        </select>

        <select
          className={`${inputCls} !w-auto`}
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          disabled={busy}
        >
          <option value="">Keep current severity</option>
          {SEVERITIES.map((v) => (
            <option key={v} value={v}>
              {v === 'info' ? 'Informational' : v[0].toUpperCase() + v.slice(1)}
            </option>
          ))}
        </select>

        <input
          className={`${inputCls} flex-1`}
          placeholder="Verification notes (explain your decision)"
          value={remarks}
          onChange={(e) => setRemarks(e.target.value)}
          required
          minLength={2}
          maxLength={5000}
          disabled={busy}
        />

        <button className={btnCls} disabled={busy}>
          {busy ? 'Saving review…' : 'Submit review'}
        </button>
      </form>

      <div className="space-y-1">
        <p className="field-kicker">Review history</p>

        {reviews.length === 0 && (
          <p className="text-sm text-ink/60">No reviews recorded yet.</p>
        )}

        {reviews.map((r) => (
          <div key={r.id} className="border border-line p-2 text-xs">
            <strong>{r.assessor_name || 'Assessor'}</strong>
            <span> → {decisionLabels[r.decision] || r.decision}</span>

            {r.remarks && <p className="mt-1">{r.remarks}</p>}

            <span className="text-ink/50">
              {r.reviewed_at
                ? new Date(r.reviewed_at).toLocaleString()
                : 'Time not recorded'}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}