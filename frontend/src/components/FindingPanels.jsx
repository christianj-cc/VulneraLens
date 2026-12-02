import { useCallback, useEffect, useState } from 'react';
import { api } from '../api.js';
import { Badge, btnCls, inputCls } from './ui.jsx';

export const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];
export const DECISIONS = ['confirmed', 'false_positive', 'needs_retest', 'mitigated'];

export function blank(v, fallback = 'Not captured in scan evidence.') {
  return v === null || v === undefined || String(v).trim() === '' ? fallback : v;
}

export function parseStoredList(value) {
  if (Array.isArray(value)) return value.map((item) => String(item).trim()).filter(Boolean);
  if (!value) return [];
  try {
    const parsed = JSON.parse(value);
    return (Array.isArray(parsed) ? parsed : [String(parsed)])
      .map((item) => String(item).trim())
      .filter(Boolean);
  } catch {
    return String(value)
      .split(/\r?\n/)
      .map((item) => item.trim())
      .filter(Boolean);
  }
}

const CLASSIFICATION_META = {
  confirmed_vulnerability: { label: 'Confirmed vulnerability', cls: 'status-confirmed' },
  potential_vulnerability: { label: 'Potential vulnerability', cls: 'status-open' },
  informational: { label: 'Informational', cls: 'status-muted' },
  likely_false_positive: { label: 'Likely false positive', cls: 'status-rejected' },
  insufficient_evidence: { label: 'Insufficient evidence', cls: 'status-open' },
};

export function getDvwaModuleUrl(finding, fallbackOrigin = 'http://127.0.0.1:8080') {
  const allowedHosts = new Set(['localhost', '127.0.0.1', 'dvwa']);
  const text = `${finding.title || ''} ${finding.category || ''}`.toLowerCase();

  const route =
    /sql.?injection|sqli/.test(text) ? 'sqli' :
    /stored.?xss/.test(text) ? 'xss_s' :
    /xss|cross.?site/.test(text) ? 'xss_r' :
    /command.?injection|os command/.test(text) ? 'exec' :
    /file.?inclusion|lfi|rfi|path.?traversal/.test(text) ? 'fi' :
    /file.?upload/.test(text) ? 'upload' :
    /csrf/.test(text) ? 'csrf' :
    /brute.?force/.test(text) ? 'brute' :
    /captcha/.test(text) ? 'captcha' :
    /weak.?session|session.?id/.test(text) ? 'weak_id' : '';

  let target = null;
  if (finding.affected_url) {
    try {
      const candidate = new URL(finding.affected_url);
      if (['http:', 'https:'].includes(candidate.protocol) && allowedHosts.has(candidate.hostname.toLowerCase())) {
        if (candidate.hostname.toLowerCase() === 'dvwa') {
          const base = new URL(fallbackOrigin);
          target = new URL(`${candidate.pathname}${candidate.search}${candidate.hash}`, base.origin);
        } else {
          target = candidate;
        }
      }
    } catch {
      // Non-URL affected location (e.g., host:port from Nmap).
    }
  }

  // Never stop at the homepage "/" when the finding clearly identifies a DVWA vulnerability module.
  if (target && (target.pathname === '/' || target.pathname === '')) {
    if (route) {
      return `${target.origin}/vulnerabilities/${route}/`;
    }
    return target.toString();
  }

  if (target) return target.toString();

  // For network/DNS items without an HTTP URL, only return a module URL if one matched.
  return route ? `${new URL(fallbackOrigin).origin}/vulnerabilities/${route}/` : '';
}

function buildFallbackSteps(finding, moduleUrl) {
  const tool = String(finding.source_tool || finding.scanner_type || '').toLowerCase();
  if (tool.includes('nmap') || finding.category === 'network_service') {
    return [
      `Confirm the exposed service reported at ${finding.affected_url || 'the target host:port'}.`,
      'Verify from the local host or authorized network whether the port and service banner are intentionally exposed.',
      'Confirm unnecessary ports are firewalled or restricted to localhost.',
    ];
  }
  if (tool.includes('dns') || finding.category === 'dns') {
    return [
      `Verify the resolved address records for ${finding.affected_url || 'the configured DVWA host'}.`,
      'Confirm that DNS resolution points only to the intended local/Docker lab interface.',
    ];
  }
  return [
    'Ensure DVWA is running and sign in using the authorized lab account.',
    `Navigate to the affected endpoint: ${moduleUrl || finding.affected_url || 'the recorded DVWA target'}.`,
    finding.http_method
      ? `Prepare a ${finding.http_method} request matching the recorded scanner evidence.`
      : 'Inspect the page or HTTP request matching the recorded scanner evidence.',
    finding.affected_parameter
      ? `Locate the recorded parameter or header: ${finding.affected_parameter}.`
      : 'Check the request headers, query parameters, or response headers referenced by the scanner.',
    finding.payload
      ? `Inspect the captured input (${finding.payload}) and verify the server response against expected secure handling.`
      : 'No triggering payload was captured in scan evidence; inspect the saved request/response evidence before testing.',
  ];
}

export function WalkthroughPanel({ finding, fallbackOrigin = 'http://127.0.0.1:8080' }) {
  const moduleUrl = getDvwaModuleUrl(finding, fallbackOrigin);
  const aiSteps = parseStoredList(finding.ai_reproduction_steps);
  const steps = aiSteps.length > 0 ? aiSteps : buildFallbackSteps(finding, moduleUrl);
  const triggeredFields = parseStoredList(finding.ai_triggered_fields);

  return (
    <div className="mt-3 border-t border-line pt-3 space-y-3 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="font-semibold">Reproduction & Verification Walkthrough</h3>
        {moduleUrl && (
          <a
            className="inline-flex border border-line px-3 py-1.5 text-xs font-semibold text-accent hover:bg-surface"
            href={moduleUrl}
            target="_blank"
            rel="noopener noreferrer"
          >
            Open affected DVWA page ↗
          </a>
        )}
      </div>

      <p className="text-xs text-ink/70">
        Authorized local DVWA lab use only. Steps below rely strictly on captured scan evidence and AI guidance without inventing payloads.
      </p>

      <div className="border border-line bg-canvas p-3 space-y-1 text-xs">
        <p className="field-kicker">Captured Endpoint & Input</p>
        <p className="font-mono break-all">
          <b>{finding.http_method || 'HTTP'}</b> {blank(finding.affected_url, 'No URL recorded')}
        </p>
        <p><b>Parameter / Header:</b> {blank(finding.affected_parameter)}</p>
        <p className="break-all"><b>Captured Payload:</b> {blank(finding.payload)}</p>
      </div>

      <div className="space-y-1.5">
        <p className="field-kicker">
          {aiSteps.length > 0 ? 'AI-Generated Reproduction Steps (Advisory)' : 'Evidence-Based Verification Guide'}
        </p>
        <ol className="list-decimal pl-5 space-y-1">
          {steps.map((step, index) => (
            <li key={index}>{step}</li>
          ))}
        </ol>
      </div>

      <div className="space-y-2 text-xs">
        <div>
          <p className="field-kicker">Likely Root Cause</p>
          <p>{finding.ai_root_cause || finding.description || 'Manual review of the scanner alert is required.'}</p>
        </div>

        <div>
          <p className="field-kicker">Triggered Fields</p>
          <p>{triggeredFields.join(', ') || finding.affected_parameter || 'No specific field established.'}</p>
        </div>

        {(finding.request_evidence || finding.evidence) && (
          <details>
            <summary className="cursor-pointer font-semibold text-accent">Request / Raw Scanner Evidence</summary>
            <pre className="mt-1 max-h-48 overflow-auto whitespace-pre-wrap border border-line bg-canvas p-2 font-mono text-xs">
              {finding.request_evidence || finding.evidence}
            </pre>
          </details>
        )}

        {finding.response_evidence && (
          <details>
            <summary className="cursor-pointer font-semibold text-accent">Response Evidence</summary>
            <pre className="mt-1 max-h-48 overflow-auto whitespace-pre-wrap border border-line bg-canvas p-2 font-mono text-xs">
              {finding.response_evidence}
            </pre>
          </details>
        )}

        <div>
          <p className="field-kicker">Remediation & Retest Guidance</p>
          <p className="whitespace-pre-line">
            {finding.ai_remediation || finding.remediation || 'Apply an appropriate fix and re-run the scan to verify.'}
          </p>
        </div>
      </div>
    </div>
  );
}

export function AiPanel({ finding: f, notes = [] }) {
  const offline = f.ai_model === 'offline-template';
  const steps = String(f.ai_remediation || '')
    .split('\n')
    .map((l) => l.replace(/^\s*\d+[.)]\s*/, '').trim())
    .filter(Boolean);
  const when = f.ai_analyzed_at ? new Date(f.ai_analyzed_at).toLocaleString() : null;
  const classMeta = f.ai_classification ? CLASSIFICATION_META[f.ai_classification] : null;
  const triggered = parseStoredList(f.ai_triggered_fields);
  const reproSteps = parseStoredList(f.ai_reproduction_steps);

  return (
    <div className="mt-3 border border-accent/40 bg-surface/60">
      <div className="flex flex-wrap items-center gap-2 border-b border-accent/40 bg-accent px-3 py-1.5 text-canvas">
        <span className="text-xs font-semibold uppercase tracking-wide">AI Analysis</span>
        <span className="text-xs opacity-80">Advisory interpretation — assessor must verify</span>
        <span className="ml-auto text-xs opacity-90">
          {offline ? 'Offline template' : f.ai_model || 'model not recorded'}
          {when && ` · ${when}`}
        </span>
      </div>

      <div className="space-y-3 p-3 text-sm">
        {offline && (
          <p className="border border-amber-500 bg-amber-100 px-2 py-1 text-xs text-black">
            Live AI was unreachable, so this output came from the built-in offline template rather than a model response.
            {notes.length > 0 && <span className="font-mono"> ({notes.join('; ')})</span>}
          </p>
        )}

        {classMeta && (
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="field-kicker !m-0">AI classification</span>
            <span className={`inline-block px-2 py-0.5 text-xs font-semibold ${classMeta.cls}`}>
              {classMeta.label}
            </span>
          </div>
        )}

        <div>
          <p className="field-kicker">AI explanation</p>
          <p className="mt-0.5">{f.ai_explanation}</p>
        </div>

        {f.ai_root_cause && (
          <div>
            <p className="field-kicker">Likely root cause</p>
            <p className="mt-0.5">{f.ai_root_cause}</p>
          </div>
        )}

        <div>
          <p className="field-kicker">Affected location & triggered fields</p>
          <p className="mt-0.5">{f.ai_affected_location || f.affected_url || 'Location not established from evidence'}</p>
          {triggered.length > 0 ? (
            <ul className="mt-1 list-disc pl-5 text-xs">
              {triggered.map((field, i) => <li key={i}><code>{field}</code></li>)}
            </ul>
          ) : (
            <p className="text-xs text-ink/60">No specific triggered field established.</p>
          )}
        </div>

        {reproSteps.length > 0 && (
          <div>
            <p className="field-kicker">AI reproduction guidance</p>
            <ol className="mt-1 list-decimal space-y-1 pl-5 text-xs">
              {reproSteps.map((step, i) => <li key={i}>{step}</li>)}
            </ol>
          </div>
        )}

        <div className="severity-comparison">
          <span className="field-kicker">Severity comparison</span>
          <span className="flex items-center gap-1 text-xs">
            Scanner/Recorded <Badge kind="severity" value={f.severity} />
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
            <ol className="mt-0.5 list-decimal space-y-0.5 pl-5 text-xs">
              {steps.map((t, i) => <li key={i}>{t}</li>)}
            </ol>
          </div>
        )}
      </div>
    </div>
  );
}

export function ReviewPanel({ findingId, reload, setError }) {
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

  useEffect(() => { load(); }, [load]);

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
          Verify the technical evidence before choosing a decision. Your decision, notes, and timestamp will be saved.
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
            <option key={d} value={d}>{decisionLabels[d]}</option>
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
          <p className="text-xs text-ink/60">No reviews recorded yet.</p>
        )}
        {reviews.map((r) => (
          <div key={r.id} className="border border-line p-2 text-xs">
            <strong>{r.assessor_name || 'Assessor'}</strong>
            <span> → {decisionLabels[r.decision] || r.decision}</span>
            {r.remarks && <p className="mt-1">{r.remarks}</p>}
            <span className="text-ink/50">
              {r.reviewed_at ? new Date(r.reviewed_at).toLocaleString() : 'Time not recorded'}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}
