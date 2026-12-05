import { useCallback, useEffect, useMemo, useState } from 'react';
import { api } from '../api.js';
import { btnCls, btnGhostCls, inputCls } from './ui.jsx';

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
  const [selected, setSelected] = useState(null);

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

  return (
    <div className="traffic-history space-y-4">
      <section className="panel">
        <div className="panel-heading">
          <div>
            <h2>HTTP Traffic History</h2>
            <p>Requests and responses captured by the ZAP proxy (cookies, tokens, and credentials redacted).</p>
          </div>

          <button className={btnCls} onClick={loadHistory} disabled={loading}>
            {loading ? 'Refreshing…' : '↻ Refresh'}
          </button>
        </div>

        <div className="flex flex-wrap gap-2 items-center p-4 border-b border-line">
          <input
            type="search"
            placeholder="Search URL, headers, or body…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className={`${inputCls} !w-64`}
          />
          <select
            className={`${inputCls} !w-auto`}
            value={methodFilter}
            onChange={(e) => setMethodFilter(e.target.value)}
          >
            <option value="all">All methods</option>
            {methods.map((method) => (
              <option key={method} value={method}>{method}</option>
            ))}
          </select>
          <select
            className={`${inputCls} !w-auto`}
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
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
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((m, index) => (
                  <tr key={m.id ?? index}>
                    <td className="primary-cell">{m.method || '—'}</td>
                    <td style={{ maxWidth: 420, wordBreak: 'break-word' }} className="font-mono text-xs">
                      {m.url || '—'}
                    </td>
                    <td>{m.statusCode ?? m.status ?? '—'}</td>
                    <td>
                      {m.timestamp
                        ? new Date(Number(m.timestamp)).toLocaleString()
                        : '—'}
                    </td>
                    <td>
                      <button
                        className="text-button"
                        onClick={() => setSelected(m)}
                      >
                        Inspect →
                      </button>
                    </td>
                  </tr>
                ))}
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
      </section>

      {selected && (
        <section className="panel traffic-detail p-4 space-y-3">
          <div className="panel-heading !p-0 !pb-3">
            <div>
              <h2>Traffic Details</h2>
              <p className="font-mono">{selected.method || 'HTTP'} · {selected.url || 'Unknown URL'}</p>
            </div>
            <button className="text-button" onClick={() => setSelected(null)}>
              Close ✕
            </button>
          </div>

          <div>
            <p className="field-kicker">Request Headers</p>
            <pre className="max-h-48 overflow-auto whitespace-pre-wrap border border-line bg-canvas p-2 font-mono text-xs">
              {display(selected.requestHeader)}
            </pre>
          </div>

          <div>
            <p className="field-kicker">Request Body</p>
            <pre className="max-h-48 overflow-auto whitespace-pre-wrap border border-line bg-canvas p-2 font-mono text-xs">
              {display(selected.requestBody)}
            </pre>
          </div>

          <div>
            <p className="field-kicker">Response Status</p>
            <pre className="border border-line bg-canvas p-2 font-mono text-xs">
              {display(selected.statusCode ?? selected.status)}
            </pre>
          </div>

          <div>
            <p className="field-kicker">Response Headers</p>
            <pre className="max-h-48 overflow-auto whitespace-pre-wrap border border-line bg-canvas p-2 font-mono text-xs">
              {display(selected.responseHeader)}
            </pre>
          </div>

          <div>
            <p className="field-kicker">Response Body</p>
            <pre className="max-h-64 overflow-auto whitespace-pre-wrap border border-line bg-canvas p-2 font-mono text-xs">
              {display(selected.responseBody)}
            </pre>
          </div>
        </section>
      )}
    </div>
  );
}
