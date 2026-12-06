export const inputCls =
  'w-full border border-line bg-canvas px-3 py-2 text-sm outline-none focus:border-accent';
export const btnCls =
  'border border-accent bg-accent px-3 py-1.5 text-sm text-canvas hover:opacity-90 disabled:opacity-50';
export const btnGhostCls =
  'border border-accent px-3 py-1.5 text-sm text-accent hover:bg-accent hover:text-canvas disabled:opacity-50';

export function Field({ label, children }) {
  return (
    <label className="block text-sm">
      <span className="mb-1 block font-semibold">{label}</span>
      {children}
    </label>
  );
}

export function ErrorMsg({ message }) {
  return message ? (
    <p role="alert" className="border border-red-700 px-3 py-2 text-sm text-red-700">
      {message}
    </p>
  ) : null;
}

const SEV = {
  critical: 'bg-red-800 text-white',
  high: 'bg-red-600 text-white',
  medium: 'bg-amber-500 text-black',
  low: 'bg-yellow-200 text-black',
  info: 'bg-surface text-ink',
};

const STATUS_STYLE = {
  open: 'status-open',
  confirmed: 'status-confirmed',
  false_positive: 'status-rejected',
  mitigated: 'status-muted',
  queued: 'status-muted',
  running: 'status-running',
  completed: 'status-confirmed',
  failed: 'status-rejected',
  draft: 'status-muted',
  in_progress: 'status-running',
  archived: 'status-muted',
  success: 'status-confirmed',
  fallback: 'status-open',
  blocked: 'status-rejected',
  cancelled: 'status-muted',
};

const ALL_CAPS_VALUES = new Set(['draft', 'low', 'medium', 'high', 'critical', 'info']);

function toTitleCase(raw) {
  return String(raw || '')
    .replaceAll('_', ' ')
    .trim()
    .replace(/\b\w/g, (ch) => ch.toUpperCase());
}

export function Badge({ value, kind }) {
  const normalized = String(value || '').toLowerCase();
  const cls =
    kind === 'severity'
      ? SEV[normalized] || 'bg-surface text-ink'
      : STATUS_STYLE[normalized] || 'bg-surface text-ink';

  const LABELS = {
    info: 'INFO',
    false_positive: 'Rejected',
    open: 'Pending Review',
    needs_retest: 'Needs Retesting',
    in_progress: 'In Progress',
  };

  let label;
  if (ALL_CAPS_VALUES.has(normalized)) {
    label = (LABELS[normalized] || normalized.replaceAll('_', ' ')).toUpperCase();
  } else {
    label = LABELS[normalized] || (value ? toTitleCase(value) : 'Unknown');
  }

  return (
    <span className={`inline-block px-2 py-0.5 text-xs font-semibold tracking-wide ${cls}`}>
      {label}
    </span>
  );
}

export function DeactivateIcon() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <circle cx="12" cy="12" r="10" />
      <line x1="4.93" y1="4.93" x2="19.07" y2="19.07" />
    </svg>
  );
}

export function ReactivateIcon() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M18 13a6 6 0 1 1-6-6" />
      <polyline points="18 3 18 9 12 9" />
    </svg>
  );
}

export function SettingsIcon() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <circle cx="12" cy="12" r="3" />
      <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" />
    </svg>
  );
}

export function LogoutIcon() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" />
      <polyline points="16 17 21 12 16 7" />
      <line x1="21" y1="12" x2="9" y2="12" />
    </svg>
  );
}