import GlobalDashboard from './components/GlobalDashboard.jsx';
import { useEffect, useState } from 'react';
import { api, getToken, setToken } from './api.js';
import Login from './components/Login.jsx';
import Assessments from './components/Assessments.jsx';
import AssessmentDetail from './components/AssessmentDetail.jsx';
import GlobalFindings from './components/GlobalFindings.jsx';
import GlobalReports from './components/GlobalReports.jsx';
import TrafficHistory from './components/TrafficHistory.jsx';
import Targets from './components/Targets.jsx';
import { Badge, inputCls } from './components/ui.jsx';

const NAV = [
  {
    label: 'Operations',
    items: [
      ['dashboard', 'Dashboard', '▦'],
      ['assessments', 'Assessments', '▤'],
      ['targets', 'Targets & Scope', '◎'],
      ['findings', 'Findings', '⚑'],
      ['reports', 'Reports', '▧'],
      ['traffic', 'Traffic History', '↔'],
    ],
  },
  {
    label: 'Administration',
    items: [
      ['users', 'Users', '♙'],
      ['audit', 'Audit Log', '≡'],
    ],
  },
];

const ASSESSMENT_TABS = [
  ['overview', 'Overview'],
  ['assessment-scans', 'Scan Activity'],
  ['assessment-findings', 'Findings'],
  ['assessment-reports', 'Reports'],
];

export default function App() {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(Boolean(getToken()));
  const [selected, setSelected] = useState(null);
  const [section, setSection] = useState('dashboard');

  useEffect(() => {
    if (!getToken()) return;

    api('/auth/me')
      .then(setUser)
      .catch(() => { setToken(null); setUser(null); })
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    const syncHistory = (event) => {
      const state = event.state || {};
      const nextSection = state.vlSection || (window.location.hash.replace(/^#/, '').startsWith('assessment-') ? 'overview' : window.location.hash.replace(/^#/, '')) || 'dashboard';
      setSection(['dashboard','assessments','targets','findings','reports','traffic','users','audit','overview','assessment-scans','assessment-findings','assessment-reports'].includes(nextSection) ? nextSection : 'dashboard');
      setSelected(state.vlAssessment && typeof state.vlAssessment === 'object' ? state.vlAssessment : null);
    };
    window.addEventListener('popstate', syncHistory);
    return () => window.removeEventListener('popstate', syncHistory);
  }, []);

  useEffect(() => {
    const onLogout = () => {
      setUser(null);
      setSelected(null);
    };

    window.addEventListener('vl-logout', onLogout);
    return () => window.removeEventListener('vl-logout', onLogout);
  }, []);

  function goBack() {
    if (selected) {
      setSelected(null);
      setSection('assessments');
      try { window.history.pushState({ vlSection: 'assessments', vlAssessment: null }, '', '#assessments'); } catch { /* ignore */ }
      return;
    }
    if (window.history.length > 1) window.history.back(); else navigate('dashboard');
  }

  async function logout() {
    await api('/auth/logout', { method: 'POST' }).catch(() => {});
    setToken(null);
    setUser(null);
    setSelected(null);
  }

  function navigate(key) {
    setSection(key);
    try { window.history.pushState({ vlSection: key, vlAssessment: null }, '', `#${key}`); } catch { /* ignore history errors */ }

    if (
      ['assessments', 'targets', 'dashboard', 'findings', 'reports', 'traffic', 'users', 'audit'].includes(key)
    ) {
      setSelected(null);
    }
  }

  function selectAssessmentTab(tabKey) {
    setSection(tabKey);
    if (selected) {
      try {
        window.history.pushState({ vlSection: tabKey, vlAssessment: selected }, '', `#assessment-${selected.id}-${tabKey}`);
      } catch { /* ignore */ }
    }
  }

  if (loading) return <div className="loading-screen">Loading VulneraLens…</div>;
  if (!user) return <Login onLogin={setUser} />;

  const activeSection = NAV.flatMap(g => g.items)
    .find(i => i[0] === section);

  const isAssessmentView = Boolean(selected) &&
    ['overview', 'assessment-scans', 'assessment-findings', 'assessment-reports'].includes(section);

  const assessmentTabLabel = ASSESSMENT_TABS.find(([key]) => key === section)?.[1];

  const pageTitle = isAssessmentView
    ? ({
        overview: 'Overview',
        'assessment-scans': 'Scan Activity',
        'assessment-findings': 'Assessment Findings',
        'assessment-reports': 'Assessment Reports',
      }[section])
    : activeSection?.[1] || 'Dashboard';

  const adminOnly = ['users', 'audit'].includes(section);

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">V</div>
          <div>
            <div className="brand-name">
              Vulnera<span>Lens</span>
            </div>
            <div className="brand-caption">SECURITY ASSESSMENT</div>
          </div>
        </div>

        <nav aria-label="Main navigation" className="side-nav mt-5">
          {NAV.map(group => (
            <div className="nav-group" key={group.label}>
              <div className="nav-heading">{group.label}</div>

              {group.items.map(([key, label, icon]) => {
                const disabled =
                  ['users', 'audit'].includes(key) &&
                  user.role !== 'administrator';

                return (
                  <button
                    key={key}
                    className={`nav-link ${
                      section === key ||
                      (isAssessmentView && key === 'assessments')
                        ? 'active'
                        : ''
                    }`}
                    onClick={() => navigate(key)}
                    disabled={disabled}
                    title={disabled ? 'Administrator access required' : undefined}
                  >
                    <span className="nav-icon" aria-hidden="true">
                      {icon}
                    </span>
                    <span>{label}</span>
                  </button>
                );
              })}
            </div>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <div className="profile">
            <div className="avatar">
              {(user.name || 'U').slice(0, 1).toUpperCase()}
            </div>

            <div className="profile-info">
              <strong>{user.name}</strong>
              <span>{user.role}</span>
            </div>

            <button
              className="signout"
              onClick={logout}
              title="Sign out"
              aria-label="Sign out"
            >
              ↗
            </button>
          </div>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <div className="breadcrumb">
            <button className="text-button mr-2" type="button" onClick={goBack} title="Back to previous page">← Back</button>
            <span>VulneraLens</span>

            {isAssessmentView ? (
              <>
                <span className="crumb-sep">/</span>
                <span>Assessment</span>
                <span className="crumb-sep">/</span>
                {section === 'overview' ? (
                  <strong>{selected?.name}</strong>
                ) : (
                  <>
                    <span>{selected?.name}</span>
                    <span className="crumb-sep">/</span>
                    <strong>{assessmentTabLabel}</strong>
                  </>
                )}
              </>
            ) : (
              <>
                <span className="crumb-sep">/</span>
                <strong>{pageTitle}</strong>
              </>
            )}
          </div>

          <div className="topbar-right">
            <span className="environment">
              <i /> Authorized testing only
            </span>
            <span className="topbar-user">{user.name}</span>
          </div>
        </header>

        <div className="page-content">
          <div className="page-heading">
            <div>
              <p className="eyebrow">
                {isAssessmentView
                  ? 'ASSESSMENT WORKSPACE'
                  : 'SECURITY OPERATIONS'}
              </p>

              <h1>{pageTitle}</h1>

              <p className="page-description">
                {isAssessmentView
                  ? `Assessment workspace for ${selected?.name}.`
                  : ({
                      dashboard: 'Overview of all security assessments and verification activity.',
                      assessments: 'Create and manage security assessment engagements.',
                      targets: 'Inspect the configured DVWA lab target, reachability status, and scope restrictions.',
                      findings: 'Browse findings, evidence, reproduction guidance, and verification status across assessments.',
                      reports: 'View assessment summaries and export confirmed findings globally.',
                      traffic: 'Review HTTP requests and responses captured by the ZAP proxy.',
                      users: 'Manage platform accounts and access roles.',
                      audit: 'Review recorded AI analysis and assessor decisions.',
                    }[section] || '')}
              </p>
            </div>
          </div>

          {isAssessmentView && (
            <div className="folder-tabs" role="tablist" aria-label="Assessment sections">
              {ASSESSMENT_TABS.map(([key, label]) => {
                const active = section === key;
                return (
                  <button
                    key={key}
                    type="button"
                    role="tab"
                    aria-selected={active}
                    className={`folder-tab ${active ? 'folder-tab-active' : ''}`}
                    onClick={() => selectAssessmentTab(key)}
                  >
                    {label}
                  </button>
                );
              })}
            </div>
          )}

          {adminOnly && user.role !== 'administrator' ? (
            <div className="notice">
              Administrator access is required to view this section.
            </div>
          ) : section === 'users' || section === 'audit' ? (
            <Administration section={section} />
          ) : section === 'dashboard' ? (
            <GlobalDashboard />
          ) : section === 'targets' ? (
            <Targets />
          ) : section === 'findings' ? (
            <GlobalFindings />
          ) : section === 'reports' ? (
            <GlobalReports />
          ) : section === 'traffic' ? (
            <TrafficHistory />
          ) : section === 'assessments' ? (
            <Assessments
              user={user}
              onOpen={(a) => {
                setSelected(a);
                setSection('overview');
                try { window.history.pushState({ vlSection: 'overview', vlAssessment: a }, '', `#assessment-${a.id}`); } catch { /* ignore */ }
              }}
            />
          ) : selected ? (
            <AssessmentDetail
              assessment={selected}
              section={section}
            />
          ) : (
            <div className="panel">
              <div className="panel-heading">
                <div>
                  <h2>Select an assessment first</h2>
                  <p>
                    This section contains assessment-specific information.
                    Open an assessment to continue.
                  </p>
                </div>

                <button
                  className="text-button"
                  onClick={() => navigate('assessments')}
                >
                  View assessments ↗
                </button>
              </div>
            </div>
          )}
        </div>
      </main>
    </div>
  );
}

function Administration({ section }) {
  const [rows, setRows] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [search, setSearch] = useState('');

  const load = () => {
    setLoading(true);
    return api(section === 'users' ? '/admin/users' : '/admin/audit-log')
      .then((data) => {
        setRows(Array.isArray(data) ? data : []);
        setError('');
      })
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    let alive = true;
    setLoading(true);
    setSearch('');

    api(section === 'users' ? '/admin/users' : '/admin/audit-log')
      .then((data) => {
        if (alive) {
          setRows(Array.isArray(data) ? data : []);
          setError('');
        }
      })
      .catch((e) => {
        if (alive) setError(e.message);
      })
      .finally(() => {
        if (alive) setLoading(false);
      });

    return () => {
      alive = false;
    };
  }, [section]);

  if (error) return <div className="notice notice-warning">{error}</div>;

  if (section === 'users') {
    return (
      <section className="panel">
        <div className="panel-heading">
          <div>
            <h2>Platform users</h2>
            <p>Accounts with access to this assessment workspace.</p>
          </div>
          <span className="record-count">{rows.length} accounts</span>
        </div>

        <div className="table-wrap">
          {loading ? (
            <p className="p-4 text-sm text-ink/60">Loading users…</p>
          ) : (
            <table className="data-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Email</th>
                  <th>Role</th>
                  <th>Joined</th>
                </tr>
              </thead>
              <tbody>
                {rows.map(u => (
                  <tr key={u.id}>
                    <td className="primary-cell">{u.name}</td>
                    <td>{u.email}</td>
                    <td>
                      <span className="role-label">{u.role}</span>
                    </td>
                    <td>
                      {u.created_at
                        ? new Date(u.created_at).toLocaleDateString()
                        : '—'}
                    </td>
                  </tr>
                ))}
                {!rows.length && (
                  <tr>
                    <td colSpan="4" className="empty-cell">
                      No user records.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          )}
        </div>
      </section>
    );
  }

  const term = search.trim().toLowerCase();
  const filteredRows = term
    ? rows.filter((r) =>
        `${r.event_type || ''} ${r.finding_title || ''} ${r.actor_name || ''} ${r.status || ''} ${r.details || ''}`
          .toLowerCase()
          .includes(term)
      )
    : rows;

  return (
    <section className="panel">
      <div className="panel-heading">
        <div>
          <h2>Audit activity</h2>
          <p>Recorded logins, scans, assessments, AI analyses, human verifications, and PDF exports.</p>
        </div>
        <div className="flex items-center gap-3">
          <span className="record-count">{filteredRows.length} of {rows.length} events</span>
          <button type="button" className="text-button" onClick={load} disabled={loading}>
            {loading ? 'Refreshing…' : '↻ Refresh'}
          </button>
        </div>
      </div>

      <div className="p-4 border-b border-line bg-canvas/40">
        <input
          className={`${inputCls} !w-72`}
          placeholder="Filter by activity, actor, status, or details…"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
      </div>

      <div className="table-wrap">
        {loading && !rows.length ? (
          <p className="p-4 text-sm text-ink/60">Loading audit events…</p>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Activity</th>
                <th>Target / Entity</th>
                <th>Actor</th>
                <th>Status</th>
                <th>Details</th>
              </tr>
            </thead>
            <tbody>
              {filteredRows.map((r, i) => (
                <tr key={`${r.event_type}-${r.id}-${i}`}>
                  <td className="whitespace-nowrap text-xs">
                    {r.event_at ? new Date(r.event_at).toLocaleString() : '—'}
                  </td>
                  <td className="primary-cell">{r.event_type}</td>
                  <td className="text-xs break-words" style={{ maxWidth: 240 }}>
                    {r.finding_title || (r.entity_id ? `#${r.entity_id}` : '—')}
                  </td>
                  <td className="text-xs">{r.actor_name || 'System'}</td>
                  <td>
                    <Badge value={r.status || 'success'} />
                  </td>
                  <td className="text-xs break-words" style={{ maxWidth: 340 }}>
                    {r.details || '—'}
                  </td>
                </tr>
              ))}
              {!filteredRows.length && (
                <tr>
                  <td colSpan="6" className="empty-cell">
                    {rows.length ? 'No matching audit events.' : 'No recorded activity yet.'}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        )}
      </div>
    </section>
  );
}
