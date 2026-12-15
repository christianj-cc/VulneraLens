import { useState } from 'react';
import { api, setToken } from '../api.js';
import { btnCls, ErrorMsg, Field, inputCls } from './ui.jsx';

export default function Login({ onLogin }) {
  const [form, setForm] = useState({ email: '', password: '' });
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const set = (key) => (e) => {
    setForm((previous) => ({
      ...previous,
      [key]: e.target.value,
    }));
  };

  async function submit(e) {
    e.preventDefault();
    if (busy) return;

    setError('');
    setBusy(true);

    try {
      const loginData = await api('/auth/login', {
        method: 'POST',
        body: {
          email: form.email.trim(),
          password: form.password,
        },
      });

      if (!loginData?.token) {
        throw new Error('Login succeeded but no authentication token was returned.');
      }

      setToken(loginData.token);

      let verifiedUser;

      try {
        verifiedUser = await api('/auth/me');
      } catch (verificationError) {
        setToken(null);
        throw new Error(`Login verification failed: ${verificationError.message}`);
      }

      if (!verifiedUser?.id || !verifiedUser?.email) {
        setToken(null);
        throw new Error('The backend returned an incomplete user session.');
      }

      onLogin(verifiedUser);
    } catch (err) {
      setError(err.message || 'Login failed. Please try again.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login-page">
      <form onSubmit={submit} className="login-card">
        <div className="login-brand">
          <div className="brand-mark">
            <img src="/logo-1.svg" alt="VulneraLens logo" />
          </div>
          <div>
            <div className="brand-name">
              Vulnera<span>Lens</span>
            </div>
            <div className="brand-caption">SECURITY ASSESSMENT</div>
          </div>
        </div>

        <h1 className="login-heading">Sign in</h1>
        <p className="login-subheading">
          Enter your account credentials to continue.
        </p>

        <div className="login-fields">
          <Field label="Email">
            <input
              type="email"
              className={inputCls}
              value={form.email}
              onChange={set('email')}
              required
              autoComplete="username"
            />
          </Field>

          <Field label="Password">
            <input
              type="password"
              className={inputCls}
              value={form.password}
              onChange={set('password')}
              required
              minLength={8}
              autoComplete="current-password"
            />
          </Field>
        </div>

        <ErrorMsg message={error} />

        <button
          type="submit"
          className={`${btnCls} w-full`}
          disabled={busy}
        >
          {busy ? 'Verifying session…' : 'Sign in'}
        </button>

        <p className="login-hint">
          Need an account? Ask an administrator to create one for you.
        </p>
      </form>

      <p className="login-footer">
        Authorized testing only · Local lab use
      </p>
    </div>
  );
}