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
    <div className="flex min-h-screen items-center justify-center px-6">
      <form
        onSubmit={submit}
        className="w-full max-w-sm space-y-4 border border-line bg-surface p-6"
      >
        <div>
          <h1 className="text-xl font-semibold tracking-tight">
            Vulnera<span className="text-accent">Lens</span>
          </h1>
          <p className="text-sm text-ink/70">Sign in to continue</p>
        </div>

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

        <ErrorMsg message={error} />

        <button
          type="submit"
          className={`${btnCls} w-full`}
          disabled={busy}
        >
          {busy ? 'Verifying session…' : 'Sign in'}
        </button>

        <p className="text-xs text-ink/60 text-center">
          Need an account? Ask an administrator to create one for you.
        </p>
      </form>
    </div>
  );
}