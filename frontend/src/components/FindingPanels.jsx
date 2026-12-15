import { useCallback, useEffect, useState } from 'react';
import { api } from '../api.js';
import { Badge, btnCls, btnGhostCls, inputCls } from './ui.jsx';

export function ChevronIcon({ open }) {
  return (
    <svg
      width="15"
      height="15"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      style={{ transform: open ? 'rotate(90deg)' : 'rotate(0deg)', transition: 'transform .15s' }}
    >
      <polyline points="9 18 15 12 9 6" />
    </svg>
  );
}

export function CancelIcon() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <line x1="18" y1="6" x2="6" y2="18" />
      <line x1="6" y1="6" x2="18" y2="18" />
    </svg>
  );
}

export function ArchiveIcon() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <polyline points="21 8 21 21 3 21 3 8" />
      <rect x="1" y="3" width="22" height="5" />
      <line x1="10" y1="12" x2="14" y2="12" />
    </svg>
  );
}

export function RestoreIcon() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <polyline points="1 4 1 10 7 10" />
      <path d="M3.51 15a9 9 0 1 0 2.13-9.36L1 10" />
    </svg>
  );
}

export function SparkleIcon() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9L12 3z" />
    </svg>
  );
}

export function WalkthroughIcon() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <polygon points="5 3 19 12 5 21 5 3" />
    </svg>
  );
}

export function ReviewIcon() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <polyline points="9 11 12 14 22 4" />
      <path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11" />
    </svg>
  );
}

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

  if (target && (target.pathname === '/' || target.pathname === '')) {
    if (route) {
      return `${target.origin}/vulnerabilities/${route}/`;
    }
    return target.toString();
  }

  if (target) return target.toString();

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

function buildVerificationCommand(finding, moduleUrl) {
  const tool = String(finding.source_tool || '').toLowerCase();
  const targetUrl = String(finding.affected_url || moduleUrl || '').trim();

  if (tool === 'nmap' || String(finding.category || '').toLowerCase() === 'network_service') {
    const hostPortMatch = targetUrl.match(/^(?:https?:\/\/)?([^/:]+)(?::(\d+))?/i);
    const host = hostPortMatch?.[1] || '127.0.0.1';
    const port = hostPortMatch?.[2];
    return port ? `nmap -sV -p ${port} ${host}` : `nmap -sV ${host}`;
  }

  if (tool === 'dns') {
    const hostMatch = targetUrl.match(/^(?:https?:\/\/)?([^/:]+)/i);
    const host = hostMatch?.[1] || '127.0.0.1';
    return `nslookup ${host}`;
  }

  if (!targetUrl) return '';

  const method = String(finding.http_method || 'GET').toUpperCase();
  const safeUrl = targetUrl.replace(/"/g, '\\"');
  const param = String(finding.affected_parameter || '').trim();
  const payload = String(finding.payload || '').trim();
  const isHeaderCheck = /header|cookie|x-frame|csp|content-security|hsts|server|x-powered/i.test(
    `${finding.title || ''} ${finding.category || ''}`
  );

  const parts = ['curl', isHeaderCheck ? '-sS -D - -o /dev/null' : '-i -sS'];
  if (method !== 'GET') parts.push(`-X ${method}`);
  parts.push('-b "PHPSESSID=<your_dvwa_session>; security=low"');

  if (method === 'POST' && param && payload) {
    const encoded = `${param}=${payload}`.replace(/"/g, '\\"');
    parts.push(`--data-urlencode "${encoded}"`);
  }

  parts.push(`"${safeUrl}"`);
  return parts.join(' ');
}

function buildConfirmationCue(finding) {
  const responseSnippet = String(finding.response_evidence || '')
    .split(/\r?\n/)
    .find((line) => line.trim());
  if (responseSnippet) {
    return `Look for the captured response indicator in DVWA or curl output: ${responseSnippet.trim().slice(0, 180)}`;
  }

  const evidenceSnippet = String(finding.evidence || '')
    .split(/\r?\n/)
    .find((line) => line.trim());
  if (evidenceSnippet) {
    return `Verify against the recorded scanner indicator: ${evidenceSnippet.trim().slice(0, 180)}`;
  }

  const cat = String(finding.category || '').toLowerCase();
  if (cat.includes('sql')) {
    return 'Confirmed if the response shows database error text, unexpected rows, or timing/boolean differences compared to normal input.';
  }
  if (cat.includes('xss')) {
    return 'Confirmed if your test input is reflected unencoded in the HTML response or executes in the browser.';
  }
  if (cat.includes('header') || cat.includes('configuration')) {
    return 'Confirmed if the HTTP response headers show the missing security directive or exposed server banner.';
  }
  return 'Confirmed if repeating the request under identical DVWA conditions reproduces the same response status, header, or behavior shown in the row evidence.';
}

export function WalkthroughPanel({ finding, fallbackOrigin = 'http://127.0.0.1:8080', onClose }) {
  const [copied, setCopied] = useState(false);
  const moduleUrl = getDvwaModuleUrl(finding, fallbackOrigin);
  const aiSteps = parseStoredList(finding.ai_reproduction_steps);
  const steps = aiSteps.length > 0 ? aiSteps : buildFallbackSteps(finding, moduleUrl);
  const triggeredFields = parseStoredList(finding.ai_triggered_fields);
  const verifyCmd = buildVerificationCommand(finding, moduleUrl);
  const confirmationCue = buildConfirmationCue(finding);
  const hasAiAnalysis = Boolean(finding.ai_explanation);

  async function copyCommand() {
    if (!verifyCmd || !navigator.clipboard?.writeText) return;
    try {
      await navigator.clipboard.writeText(verifyCmd);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  }

  return (
    <div className="mt-3 border border-line bg-canvas">
      <div className="flex flex-wrap items-center gap-2 border-b border-line bg-accent px-3 py-1.5 text-canvas">
        <span className="text-xs font-semibold uppercase tracking-wide">
          Recreate Vulnerability
        </span>
        <span className="border border-canvas/40 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide">
          {aiSteps.length > 0 ? 'AI-Assisted (Advisory)' : 'Evidence-Based'}
        </span>
        <span className="text-xs opacity-80">
          Authorized DVWA lab verification only
        </span>
        <div className="ml-auto flex items-center gap-2">
          {moduleUrl && (
            <a
              className="inline-flex items-center gap-1 border border-canvas/40 px-2 py-0.5 text-xs font-semibold text-canvas hover:bg-canvas/10"
              href={moduleUrl}
              target="_blank"
              rel="noopener noreferrer"
            >
              Open affected DVWA page ↗
            </a>
          )}
          {onClose && (
            <button
              type="button"
              className="border border-canvas/40 px-2 py-0.5 text-xs font-semibold text-canvas hover:bg-canvas/10"
              onClick={onClose}
            >
              Close
            </button>
          )}
        </div>
      </div>

      <div className="space-y-3 p-3 text-sm">
        {verifyCmd && (
          <div className="border border-line bg-surface p-2.5 space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <p className="field-kicker">Verification Command (Captured Target Only)</p>
              <button
                type="button"
                className="border border-line bg-canvas px-2 py-0.5 text-[11px] font-semibold text-ink hover:bg-accent hover:text-canvas transition-colors"
                onClick={copyCommand}
              >
                {copied ? 'Copied' : 'Copy command'}
              </button>
            </div>
            <pre className="overflow-x-auto whitespace-pre-wrap break-all font-mono text-xs text-ink">
              {verifyCmd}
            </pre>
            {verifyCmd.startsWith('curl') && (
              <p className="text-[11px] text-ink/60">
                Replace <code className="font-mono">&lt;your_dvwa_session&gt;</code> with your active DVWA browser cookie if authentication is required.
              </p>
            )}
          </div>
        )}

        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="field-kicker">
              {aiSteps.length > 0 ? 'AI-Assisted Verification Steps (Advisory)' : 'Evidence-Based Verification Steps'}
            </p>
            {!hasAiAnalysis && (
              <span className="text-[11px] text-ink/60">
                Tip: Run <b>Analyze with AI</b> for tailored reproduction steps.
              </span>
            )}
          </div>

          {hasAiAnalysis && (finding.ai_affected_location || triggeredFields.length > 0) && (
            <p className="text-xs text-ink/75">
              <b>AI target focus:</b>{' '}
              <span className="font-mono">{finding.ai_affected_location || finding.affected_url}</span>
              {triggeredFields.length > 0 && ` · Fields: ${triggeredFields.join(', ')}`}
            </p>
          )}

          <ol className="list-decimal pl-5 space-y-1 text-xs leading-relaxed">
            {steps.map((step, index) => (
              <li key={index}>{step}</li>
            ))}
          </ol>
        </div>

        <div className="border-t border-line/70 pt-2 text-xs">
          <p className="field-kicker">What Confirms This</p>
          <p className="mt-0.5 text-ink/85">{confirmationCue}</p>
        </div>
      </div>
    </div>
  );
}

export function AiPanel({ finding: f, notes = [], onClose }) {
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
      <div className="flex flex-wrap items-center gap-2 border-b border-accent/40 px-3 py-1.5 text-canvas" style={{ background: 'linear-gradient(90deg, #713878 0%, #783859 450%, #6B263D 100%)' }}>
        <span className="text-xs font-semibold uppercase tracking-wide">AI Analysis</span>
        <span className="text-xs opacity-80">Advisory interpretation — assessor must verify</span>
        <div className="ml-auto flex items-center gap-2">
          <span className="text-xs opacity-90">
            {offline ? 'Offline template' : f.ai_model || 'model not recorded'}
            {when && ` · ${when}`}
          </span>
          {onClose && (
            <button
              type="button"
              className="border border-canvas/40 px-2 py-0.5 text-xs font-semibold text-canvas hover:bg-canvas/10"
              onClick={onClose}
            >
              Hide
            </button>
          )}
        </div>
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
          <p className="field-kicker">Affected location &amp; triggered fields</p>
          <p className="mt-0.5 font-mono text-xs break-all">
            {f.ai_affected_location || f.affected_url || 'Location not established from evidence'}
          </p>
          {triggered.length > 0 ? (
            <div className="mt-1.5 flex flex-wrap gap-1.5">
              {triggered.map((field, i) => (
                <code
                  key={i}
                  className="border border-line bg-canvas px-1.5 py-0.5 font-mono text-[11px] text-ink"
                >
                  {field}
                </code>
              ))}
            </div>
          ) : (
            <p className="mt-0.5 text-xs text-ink/60">No specific triggered field established.</p>
          )}
        </div>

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

        {reproSteps.length > 0 && (
          <p className="border-t border-line/70 pt-2 text-[11px] text-ink/70">
            Step-by-step verification and copyable lab commands are available under <b>Recreate vulnerability</b>.
          </p>
        )}
      </div>
    </div>
  );
}

const QUICK_REMARK_TEMPLATES = [
  { label: 'Verified in DVWA', text: 'Verified manually in DVWA using the captured request/response evidence.' },
  { label: 'Not reproducible / FP', text: 'Could not reproduce manually against DVWA; marked as false positive.' },
  { label: 'Mitigated & retested', text: 'Control adjusted and retested against DVWA; issue no longer reproduces.' },
  { label: 'Info baseline accepted', text: 'Reviewed informational output against local lab scope; accepted as baseline.' },
];

export function ReviewPanel({ findingId, finding, reload, setError, onClose }) {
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

  const canApplyAiSeverity =
    Boolean(finding?.ai_severity) && finding.ai_severity !== finding?.severity;
  const aiSevLabel =
    finding?.ai_severity === 'info'
      ? 'Informational'
      : finding?.ai_severity
        ? finding.ai_severity[0].toUpperCase() + finding.ai_severity.slice(1)
        : '';
  const aiClassMeta = finding?.ai_classification
    ? CLASSIFICATION_META[finding.ai_classification]
    : null;
  const hasAi = Boolean(finding?.ai_explanation);

  return (
    <div className="mt-3 border border-line bg-canvas">
      <div className="flex flex-wrap items-center gap-2 border-b border-line bg-accent px-3 py-1.5 text-canvas">
        <span className="text-xs font-semibold uppercase tracking-wide">
          Human Verification
        </span>
        <span className="text-xs opacity-80">
          Assessor decision — required before final PDF export counts this finding
        </span>
        {onClose && (
          <button
            type="button"
            className="ml-auto border border-canvas/40 px-2 py-0.5 text-xs font-semibold text-canvas hover:bg-canvas/10"
            onClick={onClose}
          >
            Close
          </button>
        )}
      </div>

      <div className="space-y-3 p-3">
        <p className="text-xs text-ink/70">
          Verify technical evidence before finalizing. Decision, severity override, and notes are logged.
        </p>

        {finding && (
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 border border-line bg-surface px-2.5 py-2 text-xs">
            <span className="flex items-center gap-1.5">
              <span className="field-kicker !m-0">Finding status</span>
              <Badge value={finding.status || 'open'} />
            </span>

            <span className="flex items-center gap-1.5">
              <span className="field-kicker !m-0">Severity (no AI)</span>
              <Badge kind="severity" value={finding.severity} />
            </span>

            <span className="flex flex-wrap items-center gap-1.5">
              <span className="field-kicker !m-0">Severity (with AI)</span>
              {finding.ai_severity ? (
                <>
                  <Badge kind="severity" value={finding.ai_severity} />
                  {aiClassMeta && (
                    <span className={`inline-block px-2 py-0.5 text-xs font-semibold ${aiClassMeta.cls}`}>
                      {aiClassMeta.label}
                    </span>
                  )}
                  {finding.ai_severity !== finding.severity ? (
                    <span className="text-ink/70">(differs from recorded)</span>
                  ) : (
                    <span className="text-ink/60">(matches)</span>
                  )}
                  {finding.ai_model === 'offline-template' && (
                    <span className="text-ink/60">· offline template</span>
                  )}
                </>
              ) : hasAi ? (
                <span className="text-ink/70">Analyzed (no AI severity recorded)</span>
              ) : (
                <span className="inline-block px-2 py-0.5 text-xs font-semibold status-muted">
                  Not analyzed
                </span>
              )}
            </span>
          </div>
        )}

        <form onSubmit={submit} className="space-y-2.5">
          <div className="flex flex-wrap items-center gap-2">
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

            {canApplyAiSeverity && (
              <button
                type="button"
                className="border border-accent/40 bg-surface px-2.5 py-1.5 text-xs font-medium text-accent hover:bg-accent hover:text-canvas transition-colors"
                onClick={() => setSeverity(finding.ai_severity)}
                disabled={busy}
              >
                Use AI suggestion: {aiSevLabel}
              </button>
            )}
          </div>

          <textarea
            rows={2}
            className={`${inputCls} w-full`}
            placeholder="Verification notes (record what you observed in DVWA or why this finding is rejected/needs retest)"
            value={remarks}
            onChange={(e) => setRemarks(e.target.value)}
            required
            minLength={2}
            maxLength={5000}
            disabled={busy}
          />

          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] text-ink/60">Quick note:</span>
              {QUICK_REMARK_TEMPLATES.map((tpl) => (
                <button
                  key={tpl.label}
                  type="button"
                  className="border border-line bg-surface px-2 py-0.5 text-[11px] text-ink/80 hover:border-ink hover:text-ink transition-colors"
                  onClick={() => setRemarks(tpl.text)}
                  disabled={busy}
                >
                  {tpl.label}
                </button>
              ))}
            </div>

            <button className={btnCls} disabled={busy}>
              {busy ? 'Saving review…' : 'Submit review'}
            </button>
          </div>
        </form>

        <div className="space-y-1.5 border-t border-line/70 pt-2">
          <p className="field-kicker">Review history</p>
          {reviews.length === 0 && (
            <p className="text-xs text-ink/60">No reviews recorded yet.</p>
          )}
          {reviews.map((r) => (
            <div key={r.id} className="border border-line bg-surface p-2 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <strong>{r.assessor_name || 'Assessor'}</strong>
                  <Badge value={r.decision} />
                </div>
                <span className="text-[11px] text-ink/55">
                  {r.reviewed_at ? new Date(r.reviewed_at).toLocaleString() : 'Time not recorded'}
                </span>
              </div>
              {r.remarks && <p className="mt-1 text-ink/85">{r.remarks}</p>}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

/* Render scanner-supplied prose as phase-grouped sections when it
   contains "Phase: ..." markers; otherwise fall back to readable bullets.
   The label is provided by the parent <summary>, so `kicker` is optional
   and defaults to null to avoid duplicate headings. */
function ScannerProse({ text, kicker = null }) {
  if (!text) return null;

  const lines = String(text).split(/\r?\n/);
  const sections = [];
  let current = null;
  const preamble = [];

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;
    const phaseMatch = line.match(/^Phase:\s*(.+)$/i);
    if (phaseMatch) {
      if (current) sections.push(current);
      current = { phase: phaseMatch[1].trim(), items: [] };
    } else if (current) {
      current.items.push(line);
    } else {
      preamble.push(line);
    }
  }
  if (current) sections.push(current);

  const heading = kicker ? <span className="field-kicker">{kicker}</span> : null;

  if (sections.length === 0) {
    return (
      <div>
        {heading}
        <ul className="scanner-prose-list">
          {preamble.map((line, i) => <li key={i}>{line}</li>)}
        </ul>
      </div>
    );
  }

  return (
    <div>
      {heading}
      {preamble.length > 0 && (
        <ul className="scanner-prose-list">
          {preamble.map((line, i) => <li key={i}>{line}</li>)}
        </ul>
      )}
      <div className="scanner-phase-list">
        {sections.map((section, si) => (
          <div className="scanner-phase" key={si}>
            <div className="scanner-phase-title">{section.phase}</div>
            <ul className="scanner-prose-list">
              {section.items.map((line, li) => <li key={li}>{line}</li>)}
            </ul>
          </div>
        ))}
      </div>
    </div>
  );
}

export function FindingRow({
  finding: f,
  isOpen,
  analyzing,
  busy,
  showWalkthrough,
  showReview,
  aiNotes,
  targetOrigin = 'http://127.0.0.1:8080',
  showAssessment = false,
  archivedView = false,
  onToggle,
  onAnalyze,
  onWalkthrough,
  onReview,
  onArchive,
  reload,
  setError,
}) {
  const [showAi, setShowAi] = useState(true);

  const activeToggleCls =
    'border border-accent bg-accent/10 px-3 py-1.5 text-sm font-medium text-accent hover:bg-accent hover:text-canvas disabled:opacity-50';

  function handleAnalyzeClick() {
    setShowAi(true);
    onAnalyze();
  }

  return (
    <>
      <tr className={isOpen ? 'is-open' : undefined}>
        <td>
          <button
            type="button"
            className="icon-action-btn"
            onClick={onToggle}
            aria-label={isOpen ? `Collapse finding ${f.id}` : `Expand finding ${f.id}`}
            title={isOpen ? 'Hide details' : 'Expand details'}
          >
            <ChevronIcon open={isOpen} />
          </button>
        </td>
        <td className="finding-summary-cell">
          <div className="primary-cell">{f.title}</div>
          <div className="finding-submeta">
            {showAssessment && (f.assessment_name || f.assessment_id) && (
              <span className="finding-meta-pill">
                {f.assessment_name || `Assessment #${f.assessment_id}`}
              </span>
            )}
            {f.affected_url && (
              <span className="font-mono break-all">{f.affected_url}</span>
            )}
            {f.affected_parameter && (
              <span className="finding-meta-pill">param: {f.affected_parameter}</span>
            )}
            {f.ai_explanation && (
              <span
                className="finding-meta-pill finding-ai-strip"
                title={`AI suggestion: ${f.ai_severity || '—'} · confidence: ${f.ai_confidence || '—'}`}
              >
                AI sev: {f.ai_severity || '—'}
                {f.ai_severity && f.severity && f.ai_severity !== f.severity && (
                  <span className="finding-ai-diff">≠ {f.severity}</span>
                )}
                {f.ai_confidence && (
                  <span className="finding-ai-conf">{f.ai_confidence} conf.</span>
                )}
              </span>
            )}
            {f.review_count > 0 && (
              <span>{f.review_count} review(s)</span>
            )}
          </div>
        </td>
        <td><Badge kind="severity" value={f.severity} /></td>
        <td><Badge value={f.status} /></td>
        <td className="text-xs">{f.source_tool || f.scanner_type || 'Scan'}</td>
        <td>
          <div className="flex items-center gap-1.5">
            {!archivedView && (
              <>
                <button
                  type="button"
                  className="icon-action-btn"
                  disabled={analyzing}
                  onClick={onAnalyze}
                  title={f.ai_explanation ? 'Re-analyze with AI' : 'Analyze with AI'}
                  aria-label={f.ai_explanation ? `Re-analyze finding ${f.id} with AI` : `Analyze finding ${f.id} with AI`}
                >
                  <SparkleIcon />
                </button>
                <button
                  type="button"
                  className="icon-action-btn"
                  onClick={onWalkthrough}
                  title="Recreate vulnerability walkthrough"
                  aria-label={`Walkthrough for finding ${f.id}`}
                >
                  <WalkthroughIcon />
                </button>
                <button
                  type="button"
                  className="icon-action-btn"
                  onClick={onReview}
                  title="Human verification review"
                  aria-label={`Review finding ${f.id}`}
                >
                  <ReviewIcon />
                </button>
              </>
            )}
            <button
              type="button"
              className="icon-action-btn"
              disabled={busy}
              onClick={onArchive}
              title={archivedView ? 'Restore finding' : 'Archive finding'}
              aria-label={`${archivedView ? 'Restore' : 'Archive'} finding ${f.id}`}
            >
              {archivedView ? <RestoreIcon /> : <ArchiveIcon />}
            </button>
          </div>
        </td>
      </tr>

      {isOpen && (
        <tr className="detail-row">
          <td colSpan="6">
            <div className="finding-detail-shell space-y-4">
              <div className="finding-detail-meta">
                {showAssessment && (
                  <div>
                    <span className="field-kicker">Assessment</span>
                    <p className="text-xs">{f.assessment_name || `Assessment #${f.assessment_id || 'unknown'}`}</p>
                  </div>
                )}
                <div>
                  <span className="field-kicker">Endpoint</span>
                  <p className="font-mono text-xs break-all">
                    {f.http_method ? `${f.http_method} ` : ''}{f.affected_url || 'Not captured'}
                  </p>
                </div>
                <div>
                  <span className="field-kicker">Parameter</span>
                  <p className="font-mono text-xs">{f.affected_parameter || 'Not captured'}</p>
                </div>
                <div>
                  <span className="field-kicker">Captured payload</span>
                  <p className="font-mono text-xs break-all">{f.payload || 'Not captured'}</p>
                </div>
                <div>
                  <span className="field-kicker">Scan</span>
                  <p className="text-xs">#{f.scan_id} · {f.scanner_type || f.source_tool || 'Recorded'}</p>
                </div>
              </div>

              {/* Controls moved up: they act as a toolbar for the whole card. */}
              {!archivedView && (
                <div className="flex flex-wrap gap-2">
                  <button type="button" className={btnGhostCls} disabled={analyzing} onClick={handleAnalyzeClick}>
                    {analyzing ? 'Analyzing…' : f.ai_explanation ? 'Re-analyze with AI' : 'Analyze with AI'}
                  </button>
                  {f.ai_explanation && !analyzing && (
                    <button
                      type="button"
                      className={showAi ? activeToggleCls : btnGhostCls}
                      onClick={() => setShowAi((v) => !v)}
                    >
                      {showAi ? 'Hide AI analysis' : 'Show AI analysis'}
                    </button>
                  )}
                  <button
                    type="button"
                    className={showWalkthrough ? activeToggleCls : btnGhostCls}
                    onClick={onWalkthrough}
                  >
                    {showWalkthrough ? 'Close walkthrough' : 'Recreate vulnerability'}
                  </button>
                  <button
                    type="button"
                    className={showReview ? activeToggleCls : btnGhostCls}
                    onClick={onReview}
                  >
                    {showReview ? 'Close review' : 'Review'}
                  </button>
                </div>
              )}

              {analyzing && (
                <p className="border border-line bg-surface px-3 py-2 text-xs">AI is analyzing this finding…</p>
              )}

              {f.ai_explanation && !analyzing && showAi && (
                <AiPanel finding={f} notes={aiNotes} onClose={() => setShowAi(false)} />
              )}

              {!archivedView && showWalkthrough && (
                <WalkthroughPanel finding={f} fallbackOrigin={targetOrigin} onClose={onWalkthrough} />
              )}

              {!archivedView && showReview && (
                <ReviewPanel findingId={f.id} finding={f} reload={reload} setError={setError} onClose={onReview} />
              )}

              {/* Raw scanner input sits below the interpretation, collapsed. */}
              {(f.description || f.remediation) && (
                <div className="finding-evidence-group space-y-2">
                  <span className="field-kicker">Scanner description &amp; remediation</span>
                  {f.description && (
                    <details>
                      <summary>Scanner description</summary>
                      <ScannerProse text={f.description} />
                    </details>
                  )}
                  {f.remediation && (
                    <details>
                      <summary>Scanner remediation</summary>
                      <ScannerProse text={f.remediation} />
                    </details>
                  )}
                </div>
              )}

              {(f.evidence || f.request_evidence || f.response_evidence || f.references_text) && (
                <div className="finding-evidence-group space-y-2">
                  <span className="field-kicker">Scanner evidence & references</span>
                  {f.evidence && (
                    <details>
                      <summary>Scanner evidence</summary>
                      <pre className="whitespace-pre-wrap max-h-56 overflow-auto">{f.evidence}</pre>
                    </details>
                  )}
                  {f.request_evidence && (
                    <details>
                      <summary>Request evidence (redacted)</summary>
                      <pre className="whitespace-pre-wrap max-h-56 overflow-auto">{f.request_evidence}</pre>
                    </details>
                  )}
                  {f.response_evidence && (
                    <details>
                      <summary>Response evidence (redacted)</summary>
                      <pre className="whitespace-pre-wrap max-h-56 overflow-auto">{f.response_evidence}</pre>
                    </details>
                  )}
                  {f.references_text && (
                    <details>
                      <summary>References</summary>
                      <pre className="whitespace-pre-wrap max-h-40 overflow-auto">{f.references_text}</pre>
                    </details>
                  )}
                </div>
              )}
            </div>
          </td>
        </tr>
      )}
    </>
  );
}

export function Pagination({ page, totalPages, totalItems, pageSize, onPageChange, position = 'bottom' }) {
  if (totalItems === 0 || totalPages <= 1) return null;
  const start = (page - 1) * pageSize + 1;
  const end = Math.min(totalItems, page * pageSize);
  const borderClass = position === 'top' ? 'border-b' : 'border-t';

  return (
    <div className={`flex flex-wrap items-center justify-between gap-3 px-4 py-3 ${borderClass} border-line bg-canvas/40 text-xs`}>
      <span className="text-ink/70">
        Showing <b>{start}–{end}</b> of <b>{totalItems}</b> · Page <b>{page}</b> of <b>{totalPages}</b>
      </span>
      <div className="flex items-center gap-1.5">
        <button
          type="button"
          className="pagination-btn"
          disabled={page <= 1}
          onClick={() => onPageChange(1)}
        >
          « First
        </button>
        <button
          type="button"
          className="pagination-btn"
          disabled={page <= 1}
          onClick={() => onPageChange(page - 1)}
        >
          ‹ Prev
        </button>
        <button
          type="button"
          className="pagination-btn"
          disabled={page >= totalPages}
          onClick={() => onPageChange(page + 1)}
        >
          Next ›
        </button>
        <button
          type="button"
          className="pagination-btn"
          disabled={page >= totalPages}
          onClick={() => onPageChange(totalPages)}
        >
          Last »
        </button>
      </div>
    </div>
  );
}