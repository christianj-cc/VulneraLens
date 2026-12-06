import { createContext, useCallback, useContext, useState } from 'react';
import { btnCls } from './ui.jsx';

const ConfirmContext = createContext(null);

export function ConfirmProvider({ children }) {
  const [state, setState] = useState(null);

  const confirm = useCallback((opts) => {
    return new Promise((resolve) => {
      setState({ ...opts, resolve });
    });
  }, []);

  function settle(result) {
    if (state?.resolve) state.resolve(result);
    setState(null);
  }

  return (
    <ConfirmContext.Provider value={confirm}>
      {children}
      {state && (
        <div
          className="modal-overlay"
          role="dialog"
          aria-modal="true"
          aria-labelledby="confirm-title"
          onClick={(e) => {
            if (e.target === e.currentTarget) settle(false);
          }}
        >
          <div className="modal-panel">
            <div className="modal-heading">
              <h2 id="confirm-title">{state.title || 'Confirm action'}</h2>
            </div>
            <div className="modal-body">
              {state.message && <p>{state.message}</p>}
              {state.detail && (
                <p className="text-xs text-ink/70 mt-2">{state.detail}</p>
              )}
            </div>
            <div className="modal-actions">
              <button
                type="button"
                className="text-button"
                onClick={() => settle(false)}
              >
                {state.cancelLabel || 'Cancel'}
              </button>
              <button
                type="button"
                className={state.destructive ? 'modal-danger-btn' : btnCls}
                onClick={() => settle(true)}
              >
                {state.confirmLabel || 'Confirm'}
              </button>
            </div>
          </div>
        </div>
      )}
    </ConfirmContext.Provider>
  );
}

export function useConfirm() {
  const ctx = useContext(ConfirmContext);
  if (!ctx) {
    throw new Error('useConfirm must be used within a <ConfirmProvider>');
  }
  return ctx;
}