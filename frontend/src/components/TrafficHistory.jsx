import { Fragment, useCallback, useEffect, useMemo, useState } from 'react';
import { api } from '../api.js';
import { btnCls, inputCls } from './ui.jsx';
import { Pagination } from './FindingPanels.jsx';

const PAGE_SIZE = 25;

const display = (value) => {
  if (value === null || value === undefined || value === '') return 'Not available';
  return typeof value === 'string' ? value : JSON.stringify(value, null, 2);
};

export default function TrafficHistory() {
  const [messages, setMessages] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [search, setSearch] = useState('');
  const [methodFilter, setMethodFilter] = useState('all');
  const [statusFilter, setStatusFilter] = useState('all');
  const [selectedKey, setSelectedKey] = useState(null);
  const [page, setPage] = useState(1);

  const loadHistory = useCallback(async () => {
    setLoading(true);
    setError('');

    try {
      const data = await api('/zap-history?start=0&count=500');
      setMessages(Array.isArray(data.messages) ? data.messages : []);
    } catch (err) {
      setError(err.message || 'Failed to load traffic history.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadHistory();
  }, [loadHistory]);

  const methods = useMemo(() => {
    const set = new Set(messages.map((m) => String(m.method || '').toUpperCase()).filter(Boolean));
    return Array.from(set).sort();
  }, [messages]);

  const filtered = useMemo(() => {
    const term = search.trim().toLowerCase();
    return messages.filter((m) => {
      const method = String(m.method || '').toUpperCase();
      if (methodFilter !== 'all' && method !== methodFilter) return false;

      const code = Number(m.statusCode ?? m.status);
      if (statusFilter !== 'all') {
        const prefix = `${Math.floor(code / 100)}xx`;
        if (prefix !== statusFilter) return false;
      }

      if (!term) return true;
      return [
        m.url,
        m.method,
        m.statusCode,
        m.responseHeader,
        m.requestHeader,
        m.requestBody,
        m.responseBody,
      ]
        .map(display)
        .join(' ')
        .toLowerCase()
        .includes(term);
    });
  }, [messages, search, methodFilter, statusFilter]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const visible = filtered.slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE);

  return (
    <div className="traffic-history space-y-4">
      <section className="panel">
        <div className="panel-heading">
          <div>
            <h2>HTTP Traffic History</h2>
            <p>Raw HTTP requests and responses captured by the OWASP ZAP proxy during scans (cookies, tokens, and credentials redacted).</p>
          </div>

          <button className={btnCls} onClick={loadHistory} disabled={loading}>
            {loading ? 'Refreshing…' : '↻ Refresh'}
          </button>
        </div>

        <div className="flex flex-wrap gap-2 items-center p-4 border-b border-line bg-canvas/40">
          <input
            type="search"
            placeholder="Search URL, headers, or body…"
            value={search}
            onChange={(e) => { setSearch(e.target.value); setPage(1); setSelectedKey(null); }}
            className={`${inputCls} !w-64`}
          />
          <select
            className={`${inputCls} !w-auto`}
            value={methodFilter}
            onChange={(e) => { setMethodFilter(e.target.value); setPage(1); setSelectedKey(null); }}
          >
            <option value="all">All methods</option>
            {methods.map((method) => (
              <option key={method} value={method}>{method}</option>
            ))}
          </select>
          <select
            className={`${inputCls} !w-auto`}
            value={statusFilter}
            onChange={(e) => { setStatusFilter(e.target.value); setPage(1); setSelectedKey(null); }}
          >
            <option value="all">All status codes</option>
            <option value="2xx">2xx Success</option>
            <option value="3xx">3xx Redirect</option>
            <option value="4xx">4xx Client Error</option>
            <option value="5xx">5xx Server Error</option>
          </select>
          <span className="record-count ml-auto">
            {filtered.length} of {messages.length} requests
          </span>
        </div>

        {error && (
          <div className="notice notice-warning m-4 flex items-center justify-between">
            <span>{error}</span>
            <button className="text-button" onClick={loadHistory}>
              Retry
            </button>
          </div>
        )}

        {loading && messages.length === 0 ? (
          <div className="notice m-4">Loading traffic history…</div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Method</th>
                  <th>URL</th>
                  <th>Status</th>
                  <th>Time</th>
                  <th style={{ textAlign: 'right' }}>Action</th>
                </tr>
              </thead>
              <tbody>
                {visible.map((m, index) => {
                  const rowKey = m.id ?? `${safePage}-${index}-${m.url}`;
                  const isOpen = selectedKey === rowKey;
                  return (
                    <Fragment key={rowKey}>
                      <tr className={isOpen ? 'is-open' : undefined}>
                        <td className="primary-cell">{m.method || '—'}</td>
                        <td style={{ maxWidth: 460, wordBreak: 'break-word' }} className="font-mono text-xs">
                          {m.url || '—'}
                        </td>
                        <td>{m.statusCode ?? m.status ?? '—'}</td>
                        <td className="text-xs whitespace-nowrap">
                          {m.timestamp
                            ? new Date(Number(m.timestamp)).toLocaleString()
                            : '—'}
                        </td>
                        <td style={{ textAlign: 'right' }}>
                          <button
                            type="button"
                            className="text-button"
                            onClick={() => setSelectedKey(isOpen ? null : rowKey)}
                          >
                            {isOpen ? 'Hide' : 'Inspect →'}
                          </button>
                        </td>
                      </tr>
                      {isOpen && (
                        <tr className="detail-row">
                          <td colSpan="5">
                            <div className="space-y-3 text-xs">
                              <div className="grid gap-3 md:grid-cols-2">
                                <div>
                                  <p className="field-kicker">Request Headers</p>
                                  <pre className="max-h-48 overflow-auto whitespace-pre-wrap border border-line bg-canvas p-2 font-mono">
                                    {display(m.requestHeader)}
                                  </pre>
                                </div>
                                <div>
                                  <p className="field-kicker">Response Headers (Status: {display(m.statusCode ?? m.status)})</p>
                                  <pre className="max-h-48 overflow-auto whitespace-pre-wrap border border-line bg-canvas p-2 font-mono">
                                    {display(m.responseHeader)}
                                  </pre>
                                </div>
                              </div>

                              <div>
                                <p className="field-kicker">Request Body</p>
                                <pre className="max-h-40 overflow-auto whitespace-pre-wrap border border-line bg-canvas p-2 font-mono">
                                  {display(m.requestBody)}
                                </pre>
                              </div>

                              <div>
                                <p className="field-kicker">Response Body</p>
                                <pre className="max-h-64 overflow-auto whitespace-pre-wrap border border-line bg-canvas p-2 font-mono">
                                  {display(m.responseBody)}
                                </pre>
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
                {!filtered.length && !loading && (
                  <tr>
                    <td colSpan="5" className="empty-cell">
                      {messages.length
                        ? 'No matching traffic found.'
                        : 'No HTTP traffic captured yet. Run an OWASP ZAP scan or browse DVWA through ZAP first.'}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        )}

        {!loading && (
          <Pagination
            page={safePage}
            totalPages={totalPages}
            totalItems={filtered.length}
            pageSize={PAGE_SIZE}
            onPageChange={(next) => { setPage(next); setSelectedKey(null); }}
          />
        )}
      </section>
    </div>
  );
}
