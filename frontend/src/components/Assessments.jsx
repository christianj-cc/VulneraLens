import { useCallback, useEffect, useState } from 'react';
import { api } from '../api.js';
import { useConfirm } from './ConfirmDialog.jsx';
import { Badge, btnCls, btnGhostCls, ErrorMsg, Field, inputCls } from './ui.jsx';

const STATUSES = ['draft', 'in_progress', 'completed'];

function OpenIcon() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6" />
      <polyline points="15 3 21 3 21 9" />
      <line x1="10" y1="14" x2="21" y2="3" />
    </svg>
  );
}

function EditIcon() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M12 20h9" />
      <path d="M16.5 3.5a2.121 2.121 0 1 1 3 3L7 19l-4 1 1-4L16.5 3.5z" />
    </svg>
  );
}

function ArchiveIcon() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <polyline points="21 8 21 21 3 21 3 8" />
      <rect x="1" y="3" width="22" height="5" />
      <line x1="10" y1="12" x2="14" y2="12" />
    </svg>
  );
}

function RestoreIcon() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <polyline points="1 4 1 10 7 10" />
      <path d="M3.51 15a9 9 0 1 0 2.13-9.36L1 10" />
    </svg>
  );
}

export default function Assessments({ user, onOpen }) {
  const confirm = useConfirm();
  const [items, setItems] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [archivedView, setArchivedView] = useState(false);
  const [form, setForm] = useState({ name: '', description: '', status: 'draft' });
  const [editingId, setEditingId] = useState(null);
  const [editForm, setEditForm] = useState({ name: '', description: '', status: 'draft' });

  const load = useCallback(async () => {
    try {
      setItems(await api(`/assessments${archivedView ? '?archived=1' : ''}`));
      setError('');
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }, [archivedView]);

  useEffect(() => {
    setLoading(true);
    load();
  }, [load]);

  async function create(e) {
    e.preventDefault();
    try {
      await api('/assessments', { method: 'POST', body: form });
      setForm({ name: '', description: '', status: 'draft' });
      await load();
    } catch (e) {
      setError(e.message);
    }
  }

  function startEdit(a) {
    setEditingId(a.id);
    setEditForm({
      name: a.name || '',
      description: a.description || '',
      status: STATUSES.includes(a.status) ? a.status : 'draft',
    });
  }

  async function saveEdit(e) {
    e.preventDefault();
    try {
      await api(`/assessments/${editingId}`, { method: 'PUT', body: editForm });
      setEditingId(null);
      await load();
    } catch (err) {
      setError(err.message);
    }
  }

  async function archive(a) {
    const ok = await confirm({
      title: 'Archive assessment?',
      message: `Archive "${a.name}"?`,
      detail: 'All assessment data will be retained and can be restored later from the archive.',
      confirmLabel: 'Archive',
      destructive: true,
    });
    if (!ok) return;
    try {
      await api(`/assessments/${a.id}/archive`, { method: 'POST' });
      await load();
    } catch (e) {
      setError(e.message);
    }
  }

  async function restore(a) {
    try {
      await api(`/assessments/${a.id}/restore`, { method: 'POST' });
      await load();
    } catch (e) {
      setError(e.message);
    }
  }

  return (
    <div className="space-y-6">
      <ErrorMsg message={error} />

      {!archivedView && (
        <form onSubmit={create} className="grid gap-3 border border-line bg-surface p-4 md:grid-cols-4">
          <Field label="Assessment name">
            <input
              className={inputCls}
              value={form.name}
              minLength={2}
              required
              onChange={(e) => setForm({ ...form, name: e.target.value })}
            />
          </Field>
          <div className="md:col-span-2">
            <Field label="Description">
              <input
                className={inputCls}
                value={form.description}
                onChange={(e) => setForm({ ...form, description: e.target.value })}
              />
            </Field>
          </div>
          <div className="flex items-end gap-2">
            <select
              className={inputCls}
              value={form.status}
              onChange={(e) => setForm({ ...form, status: e.target.value })}
            >
              {STATUSES.map((s) => (
                <option key={s} value={s}>{s.replace('_', ' ')}</option>
              ))}
            </select>
            <button className={btnCls}>Create</button>
          </div>
          <div className="md:col-span-4 text-xs text-ink/60">
            The only supported target is the configured local DVWA instance. Target assignment is automatic.
          </div>
        </form>
      )}

      {editingId !== null && (
        <form onSubmit={saveEdit} className="grid gap-3 border border-accent/40 bg-surface p-4 md:grid-cols-4">
          <div className="md:col-span-4 flex items-center justify-between">
            <strong className="text-sm">Edit Assessment #{editingId}</strong>
            <button type="button" className="text-button" onClick={() => setEditingId(null)}>Cancel</button>
          </div>
          <Field label="Name">
            <input
              className={inputCls}
              value={editForm.name}
              minLength={2}
              required
              onChange={(e) => setEditForm({ ...editForm, name: e.target.value })}
            />
          </Field>
          <div className="md:col-span-2">
            <Field label="Description">
              <input
                className={inputCls}
                value={editForm.description}
                onChange={(e) => setEditForm({ ...editForm, description: e.target.value })}
              />
            </Field>
          </div>
          <div className="flex items-end gap-2">
            <select
              className={inputCls}
              value={editForm.status}
              onChange={(e) => setEditForm({ ...editForm, status: e.target.value })}
            >
              {STATUSES.map((s) => (
                <option key={s} value={s}>{s.replace('_', ' ')}</option>
              ))}
            </select>
            <button className={btnGhostCls}>Save</button>
          </div>
        </form>
      )}

      <div className="flex items-center justify-between">
        <h2 className="font-semibold">
          {archivedView ? 'Archived assessments' : 'Assessments'}{' '}
          <span className="record-count">{items.length}</span>
        </h2>
        <button className="text-button" onClick={() => { setEditingId(null); setArchivedView((v) => !v); }}>
          {archivedView ? 'View active assessments' : 'View archive'}
        </button>
      </div>

      <div className="panel table-wrap">
        {loading ? (
          <p className="p-4 text-sm text-ink/60">Loading assessments…</p>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th>Assessment</th>
                <th>Status</th>
                <th>Created by</th>
                <th>Created</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {items.map((a) => (
                <tr key={a.id}>
                  <td className="primary-cell">
                    {a.name}
                    <div className="text-xs text-ink/50">{a.description || 'DVWA-only assessment'}</div>
                  </td>
                  <td><Badge value={a.status} /></td>
                  <td>{a.created_by_name || user?.name || '—'}</td>
                  <td>{a.created_at ? new Date(a.created_at).toLocaleDateString() : '—'}</td>
                  <td>
                    <div className="flex items-center gap-1.5">
                      {!archivedView && (
                        <>
                          <button
                            type="button"
                            className="icon-action-btn"
                            onClick={() => onOpen(a)}
                            title="Open assessment"
                            aria-label={`Open ${a.name}`}
                          >
                            <OpenIcon />
                          </button>
                          <button
                            type="button"
                            className="icon-action-btn"
                            onClick={() => startEdit(a)}
                            title="Edit assessment"
                            aria-label={`Edit ${a.name}`}
                          >
                            <EditIcon />
                          </button>
                        </>
                      )}
                      {archivedView ? (
                        <button
                          type="button"
                          className="icon-action-btn"
                          onClick={() => restore(a)}
                          title="Restore assessment"
                          aria-label={`Restore ${a.name}`}
                        >
                          <RestoreIcon />
                        </button>
                      ) : (
                        <button
                          type="button"
                          className="icon-action-btn"
                          onClick={() => archive(a)}
                          title="Archive assessment"
                          aria-label={`Archive ${a.name}`}
                        >
                          <ArchiveIcon />
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
              {!items.length && (
                <tr>
                  <td colSpan="5" className="empty-cell">
                    {archivedView ? 'No archived assessments.' : 'No assessments created yet.'}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}