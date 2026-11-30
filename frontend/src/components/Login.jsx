import { useState } from 'react';
import { api, setToken } from '../api.js';
import { btnCls, ErrorMsg, Field, inputCls } from './ui.jsx';

export default function Login({ onLogin }) {
  const [mode, setMode] = useState('login');
  const [form, setForm] = useState({
    name: '',
    email: '',
    password: '',
  });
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
      // Register first when the user selected registration.
      if (mode === 'register') {
        await api('/auth/register', {
          method: 'POST',
          body: {
            name: form.name.trim(),
            email: form.email.trim(),
            password: form.password,
          },
        });
      }

      // Authenticate credentials.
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

      // Store token temporarily so /auth/me can authenticate.
      setToken(loginData.token);

      // Verify that the token is accepted by the backend.
      let verifiedUser;

      try {
        verifiedUser = await api('/auth/me');
      } catch (verificationError) {
        // Do not keep a token that failed verification.
        setToken(null);

        throw new Error(
          `Login verification failed: ${verificationError.message}`
        );
      }

      if (!verifiedUser?.id || !verifiedUser?.email) {
        setToken(null);
        throw new Error('The backend returned an incomplete user session.');
      }

      // Only enter the app after session verification.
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

          <p className="text-sm text-ink/70">
            {mode === 'login'
              ? 'Sign in to continue'
              : 'Create an assessor account'}
          </p>
        </div>

        {mode === 'register' && (
          <Field label="Name">
            <input
              className={inputCls}
              value={form.name}
              onChange={set('name')}
              required
              minLength={2}
              maxLength={100}
              autoComplete="name"
            />
          </Field>
        )}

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
            autoComplete={
              mode === 'login' ? 'current-password' : 'new-password'
            }
          />
        </Field>

        <ErrorMsg message={error} />

        <button
          type="submit"
          className={`${btnCls} w-full`}
          disabled={busy}
        >
          {busy
            ? 'Verifying session…'
            : mode === 'login'
              ? 'Sign in'
              : 'Register & sign in'}
        </button>

        <button
          type="button"
          className="w-full text-sm text-accent underline"
          disabled={busy}
          onClick={() => {
            setMode((previous) =>
              previous === 'login' ? 'register' : 'login'
            );
            setError('');
          }}
        >
          {mode === 'login'
            ? 'Need an account? Register'
            : 'Have an account? Sign in'}
        </button>
      </form>
    </div>
  );
}