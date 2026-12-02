import { useCallback, useEffect, useMemo, useState } from 'react';
import { api } from '../api.js';
import { Badge, ErrorMsg, inputCls } from './ui.jsx';
import { AiPanel, blank, parseStoredList, ReviewPanel, WalkthroughPanel } from './FindingPanels.jsx';

const PAGE_SIZE = 25;

function siteLabel(raw) {
  try {
    return new URL(raw).host || 'Site/target not recorded';
  } catch {
    return 'Site/target not recorded';
  }
}

export default function GlobalFindings() {
  const [items, setItems] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [archived, setArchived] = useState(false);
  const [expanded, setExpanded] = useState(null);
  const [recreate, setRecreate] = useState(null);
  const [busy, setBusy] = useState(null);
  const [reviewing, setReviewing] = useState(null);
  const [aiNotes, setAiNotes] = useState({});
  const [filter, setFilter] = useState('');
  const [sevFilter, setSevFilter] = useState('all');
  const [statusFilter, setStatusFilter] = useState('all');
  const [limit, setLimit] = useState(PAGE_SIZE);

  const load = useCallback(async () => {
    try {
      setItems(await api(`/findings${archived ? '?archived=1' : ''}`));
      setError('');
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }, [archived]);

  useEffect(() => {
    setLoading(true);
    setLimit(PAGE_SIZE);
    load();
  }, [load]);

  async function toggleArchive(f) {
    setBusy(f.id);
    try {
      await api(`/findings/${f.id}/${archived ? 'restore' : 'archive'}`, { method: 'POST' });
      await load();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(null);
    }
  }

  async function reanalyze(f) {
    setBusy(f.id);
    try {
      const res = await api(`/findings/${f.id}/analyze`, { method: 'POST', body: {} });
      setAiNotes((n) => ({ ...n, [f.id]: res.ai_errors ?? [] }));
      await load();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(null);
    }
  }

  const filteredItems = useMemo(() => {
    const term = filter.trim().toLowerCase();
    return items.filter((f) => {
      if (sevFilter !== 'all' && f.severity !== sevFilter) return false;
      if (statusFilter !== 'all' && f.status !== statusFilter) return false;
      if (!term) return true;
      return `${f.title || ''} ${f.affected_url || ''} ${f.affected_parameter || ''} ${f.description || ''} ${f.source_tool || ''}`
        .toLowerCase()
        .includes(term);
    });
  }, [items, filter, sevFilter, statusFilter]);

  const visibleItems = filteredItems.slice(0, limit);

  const groupedItems = useMemo(() => {
    return visibleItems.reduce((groups, f) => {
      const site = siteLabel(f.affected_url);
      (groups[site] ||= []).push(f);
      return groups;
    }, {});
  }, [visibleItems]);

  return (
    <div className="space-y-4">
      <ErrorMsg message={error} />

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="font-semibold">
            {archived ? 'Archived findings' : 'All findings'}{' '}
            <span className="record-count">
              {filteredItems.length} of {items.length}
            </span>
          </h2>
          <p className="helper-text !mx-0">
            Findings across assessments, linked to their original scan and target.
          </p>
        </div>

        <div className="flex flex-wrap gap-2 items-center">
          <input
            className={`${inputCls} !w-56`}
            placeholder="Search title, URL, parameter…"
            value={filter}
            onChange={(e) => { setFilter(e.target.value); setLimit(PAGE_SIZE); }}
          />
          <select
            className={`${inputCls} !w-auto`}
            value={sevFilter}
            onChange={(e) => { setSevFilter(e.target.value); setLimit(PAGE_SIZE); }}
          >
            <option value="all">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Informational</option>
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
          <button className="text-button" onClick={() => setArchived((v) => !v)}>
            {archived ? 'Active findings' : 'View archive'}
          </button>
        </div>
      </div>

      {loading && <div className="notice">Loading findings…</div>}

      {!loading && Object.entries(groupedItems).map(([site, siteFindings]) => (
        <section className="panel p-3 space-y-3" key={site}>
          <h3 className="font-semibold border-b border-line pb-2">
            {site} <span className="record-count">{siteFindings.length} shown</span>
          </h3>

          {siteFindings.map((f) => (
            <article className="finding-card space-y-2" key={f.id}>
              <div className="flex flex-wrap items-center gap-2">
                <Badge kind="severity" value={f.severity} />
                <Badge value={f.status} />
                <strong className="finding-title">{f.title}</strong>
                <span className="ml-auto text-xs text-ink/50">
                  {f.source_tool || f.scanner_type || 'Source unavailable'}
                  {f.review_count > 0 && ` · ${f.review_count} review(s)`}
                </span>
              </div>

              <p className="text-xs font-mono break-all">
                {f.affected_url || 'Affected URL not captured'}
                {f.affected_parameter ? ` · param: ${f.affected_parameter}` : ''}
              </p>

              <p className="text-sm">{f.description || 'No scanner description available.'}</p>

              <div className="flex flex-wrap gap-3">
                <button className="text-button" onClick={() => setExpanded(expanded === f.id ? null : f.id)}>
                  {expanded === f.id ? 'Hide details' : 'Expand details'}
                </button>
                <button className="text-button" onClick={() => setRecreate(recreate === f.id ? null : f.id)}>
                  {recreate === f.id ? 'Hide walkthrough' : 'Recreate vulnerability'}
                </button>
                <button className="text-button" onClick={() => setReviewing(reviewing === f.id ? null : f.id)}>
                  {reviewing === f.id ? 'Close review' : 'Review'}
                </button>
                <button className="text-button" disabled={busy === f.id} onClick={() => reanalyze(f)}>
                  {busy === f.id ? 'Working…' : f.ai_explanation ? 'Re-analyze with AI' : 'Analyze with AI'}
                </button>
                <button className="text-button" disabled={busy === f.id} onClick={() => toggleArchive(f)}>
                  {archived ? 'Restore' : 'Archive'}
                </button>
              </div>

              {expanded === f.id && (
                <div className="border-t border-line pt-3 space-y-2 text-xs">
                  <Detail label="Assessment" value={f.assessment_name || `Assessment #${f.assessment_id || 'unknown'}`} />
                  <Detail label="Scan" value={`Scan #${f.scan_id} · ${f.scanner_type || 'scanner not recorded'}`} />
                  <Detail label="Detection timestamp" value={f.created_at ? new Date(f.created_at).toLocaleString() : 'Not recorded'} />
                  <Detail label="HTTP method" value={blank(f.http_method)} />
                  <Detail label="Parameter" value={blank(f.affected_parameter)} />
                  <Detail label="Payload" value={blank(f.payload)} />
                  <Detail label="Request evidence" value={blank(f.request_evidence || f.evidence)} />
                  <Detail label="Response evidence" value={blank(f.response_evidence)} />
                  <Detail label="Scanner remediation" value={blank(f.remediation)} />
                  <Detail label="References" value={blank(f.references_text)} />
                  {f.ai_explanation && <AiPanel finding={f} notes={aiNotes[f.id]} />}
                </div>
              )}

              {expanded !== f.id && f.ai_explanation && (
                <AiPanel finding={f} notes={aiNotes[f.id]} />
              )}

              {recreate === f.id && (
                <WalkthroughPanel finding={f} />
              )}

              {reviewing === f.id && (
                <ReviewPanel findingId={f.id} reload={load} setError={setError} />
              )}
            </article>
          ))}
        </section>
      ))}

      {!loading && filteredItems.length > limit && (
        <div className="flex justify-center">
          <button
            className="text-button border border-line bg-surface px-4 py-2"
            onClick={() => setLimit((n) => n + PAGE_SIZE)}
          >
            Show more findings ({filteredItems.length - limit} remaining)
          </button>
        </div>
      )}

      {!loading && filteredItems.length === 0 && (
        <div className="panel empty-cell">
          {archived ? 'No archived findings.' : items.length ? 'No findings match the current filter.' : 'No findings recorded yet.'}
        </div>
      )}
    </div>
  );
}

function Detail({ label, value }) {
  return (
    <div>
      <div className="field-kicker">{label}</div>
      <div className="whitespace-pre-wrap break-words font-mono">{value}</div>
    </div>
  );
}
