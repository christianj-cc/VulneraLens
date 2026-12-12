import { useCallback, useEffect, useMemo, useState } from 'react';
import { api } from '../api.js';
import { useConfirm } from './ConfirmDialog.jsx';
import { ErrorMsg, inputCls } from './ui.jsx';
import { FindingRow, Pagination, SEVERITIES } from './FindingPanels.jsx';

const PAGE_SIZE = 25;

export default function GlobalFindings() {
  const confirm = useConfirm();
  const [items, setItems] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [archived, setArchived] = useState(false);
  const [expandedId, setExpandedId] = useState(null);
  const [recreate, setRecreate] = useState(null);
  const [busyId, setBusyId] = useState(null);
  const [analyzingId, setAnalyzingId] = useState(null);
  const [reviewing, setReviewing] = useState(null);
  const [aiNotes, setAiNotes] = useState({});
  const [filter, setFilter] = useState('');
  const [sevFilter, setSevFilter] = useState('all');
  const [statusFilter, setStatusFilter] = useState('all');
  const [sourceFilter, setSourceFilter] = useState('all');
  const [page, setPage] = useState(1);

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
    setExpandedId(null);
    setRecreate(null);
    setReviewing(null);
    setPage(1);
    load();
  }, [load]);

  async function toggleArchive(f) {
    const isArchiving = !archived;
    const ok = await confirm({
      title: isArchiving ? 'Archive finding?' : 'Restore finding?',
      message: `${isArchiving ? 'Archive' : 'Restore'} "${f.title}"?`,
      detail: isArchiving
        ? 'It will be removed from the active findings list but its review history and audit trail will be preserved.'
        : 'The finding will return to the active findings list.',
      confirmLabel: isArchiving ? 'Archive' : 'Restore',
      destructive: isArchiving,
    });
    if (!ok) return;

    setBusyId(f.id);
    try {
      await api(`/findings/${f.id}/${isArchiving ? 'archive' : 'restore'}`, { method: 'POST' });
      if (expandedId === f.id) setExpandedId(null);
      await load();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusyId(null);
    }
  }

  async function reanalyze(f) {
    setExpandedId(f.id);
    setAnalyzingId(f.id);
    try {
      const res = await api(`/findings/${f.id}/analyze`, { method: 'POST', body: {} });
      setAiNotes((n) => ({ ...n, [f.id]: res.ai_errors ?? [] }));
      await load();
    } catch (e) {
      setError(e.message);
    } finally {
      setAnalyzingId(null);
    }
  }

  function toggleRowPanel(fid, currentPanel, setter) {
    setExpandedId(fid);
    setter(currentPanel === fid ? null : fid);
  }

  const sources = useMemo(() => {
    const set = new Set(items.map((f) => f.source_tool || f.scanner_type || 'Scan').filter(Boolean));
    return Array.from(set).sort();
  }, [items]);

  const filteredItems = useMemo(() => {
    const term = filter.trim().toLowerCase();
    return items.filter((f) => {
      if (sevFilter !== 'all' && f.severity !== sevFilter) return false;
      if (statusFilter !== 'all' && f.status !== statusFilter) return false;
      const src = f.source_tool || f.scanner_type || 'Scan';
      if (sourceFilter !== 'all' && src !== sourceFilter) return false;
      if (!term) return true;
      return `${f.title || ''} ${f.assessment_name || ''} ${f.affected_url || ''} ${f.affected_parameter || ''} ${f.description || ''} ${src}`
        .toLowerCase()
        .includes(term);
    });
  }, [items, filter, sevFilter, statusFilter, sourceFilter]);

  const totalPages = Math.max(1, Math.ceil(filteredItems.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const visibleItems = filteredItems.slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE);

  function handlePageChange(next) {
    setPage(next);
    setExpandedId(null);
  }

  return (
    <div className="space-y-6">
      <ErrorMsg message={error} />

      <section className="panel">
        <div className="panel-heading">
          <div>
            <h2>{archived ? 'Archived findings' : 'All findings'}</h2>
            <p>
              {archived
                ? 'Restore archived findings to include them back in active triage.'
                : 'Findings across assessments, linked to their original scan and target.'}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <span className="record-count">
              {filteredItems.length} of {items.length} findings
            </span>
            <button className="text-button" onClick={() => setArchived((v) => !v)}>
              {archived ? 'Show active findings' : 'View archive'}
            </button>
          </div>
        </div>

        <div className="flex flex-wrap gap-2 items-center p-4 border-b border-line bg-canvas/40">
          <input
            className={`${inputCls} !w-64`}
            placeholder="Search title, assessment, URL, param…"
            value={filter}
            onChange={(e) => { setFilter(e.target.value); setPage(1); }}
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

        {!loading && (
          <Pagination
            position="top"
            page={safePage}
            totalPages={totalPages}
            totalItems={filteredItems.length}
            pageSize={PAGE_SIZE}
            onPageChange={handlePageChange}
          />
        )}

        <div className="table-wrap">
          {loading ? (
            <p className="p-4 text-sm text-ink/60">Loading findings…</p>
          ) : (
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
                {visibleItems.map((f) => (
                  <FindingRow
                    key={f.id}
                    finding={f}
                    isOpen={expandedId === f.id}
                    analyzing={analyzingId === f.id}
                    busy={busyId === f.id}
                    showWalkthrough={recreate === f.id}
                    showReview={reviewing === f.id}
                    aiNotes={aiNotes[f.id]}
                    showAssessment
                    archivedView={archived}
                    onToggle={() => setExpandedId(expandedId === f.id ? null : f.id)}
                    onAnalyze={() => reanalyze(f)}
                    onWalkthrough={() => toggleRowPanel(f.id, recreate, setRecreate)}
                    onReview={() => toggleRowPanel(f.id, reviewing, setReviewing)}
                    onArchive={() => toggleArchive(f)}
                    reload={load}
                    setError={setError}
                  />
                ))}
                {filteredItems.length === 0 && (
                  <tr>
                    <td colSpan="6" className="empty-cell">
                      {archived ? 'No archived findings.' : items.length ? 'No findings match the current filter.' : 'No findings recorded yet.'}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          )}
        </div>

        {!loading && (
          <Pagination
            position="bottom"
            page={safePage}
            totalPages={totalPages}
            totalItems={filteredItems.length}
            pageSize={PAGE_SIZE}
            onPageChange={handlePageChange}
          />
        )}
      </section>
    </div>
  );
}