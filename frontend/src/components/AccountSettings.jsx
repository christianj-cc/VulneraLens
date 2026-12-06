import { useState } from 'react';
import { api, setToken } from '../api.js';
import { btnCls, ErrorMsg, Field, inputCls } from './ui.jsx';
import { useConfirm } from './ConfirmDialog.jsx';

export default function AccountSettings({ user, onUpdate }) {
  const [profile, setProfile] = useState({
    name: user?.name || '',
  });
  const [profileBusy, setProfileBusy] = useState(false);
  const [profileError, setProfileError] = useState('');
  const [profileSaved, setProfileSaved] = useState(false);

  const [pwd, setPwd] = useState({
    current_password: '',
    new_password: '',
    confirm_password: '',
  });
  const [pwdBusy, setPwdBusy] = useState(false);
  const [pwdError, setPwdError] = useState('');
  const [pwdSaved, setPwdSaved] = useState(false);
  
  const confirm = useConfirm();

  async function submitProfile(e) {
    e.preventDefault();
    if (profileBusy) return;

    setProfileBusy(true);
    setProfileError('');
    setProfileSaved(false);

    try {
      const res = await api('/auth/update-profile', {
        method: 'POST',
        body: { name: profile.name.trim() },
      });

      // Option B: backend returns { user, token } — swap both so the new
      // name is immediately in effect (sidebar, JWT payload, everything).
      if (res?.token) setToken(res.token);
      if (res?.user) onUpdate(res.user);

      setProfileSaved(true);
    } catch (err) {
      setProfileError(err.message || 'Failed to update profile.');
    } finally {
      setProfileBusy(false);
    }
  }

  async function submitPassword(e) {
    e.preventDefault();
    if (pwdBusy) return;

    const ok = await confirm({
      title: 'Change password?',
      message: 'Update your account password?',
      detail: 'You will stay signed in. Use this new password the next time you sign in.',
      confirmLabel: 'Change password',
    });
    if (!ok) return;

    setPwdBusy(true);
    setPwdError('');
    setPwdSaved(false);

    try {
      await api('/auth/change-password', {
        method: 'POST',
        body: {
          current_password: pwd.current_password,
          new_password: pwd.new_password,
          confirm_password: pwd.confirm_password,
        },
      });

      setPwd({ current_password: '', new_password: '', confirm_password: '' });
      setPwdSaved(true);
    } catch (err) {
      setPwdError(err.message || 'Failed to change password.');
    } finally {
      setPwdBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <section className="panel">
        <div className="panel-heading">
          <div>
            <h2>Profile</h2>
            <p>Change the name shown next to your activity. Your email is not editable.</p>
          </div>
        </div>

        <form onSubmit={submitProfile} className="grid gap-3 p-4 md:grid-cols-2">
          <Field label="Display name">
            <input
              className={inputCls}
              value={profile.name}
              onChange={(e) => setProfile({ ...profile, name: e.target.value })}
              required
              minLength={2}
              maxLength={100}
              autoComplete="name"
            />
          </Field>
          <Field label="Email (read-only)">
            <input
              className={`${inputCls} opacity-70`}
              value={user?.email || ''}
              readOnly
              disabled
            />
          </Field>

          <div className="md:col-span-2 flex items-center gap-3">
            <button className={btnCls} disabled={profileBusy}>
              {profileBusy ? 'Saving…' : 'Save profile'}
            </button>
            {profileSaved && (
              <span className="text-xs text-green-800">Profile updated.</span>
            )}
          </div>

          {profileError && (
            <div className="md:col-span-2">
              <ErrorMsg message={profileError} />
            </div>
          )}
        </form>
      </section>

      <section className="panel">
        <div className="panel-heading">
          <div>
            <h2>Password</h2>
            <p>Enter your current password to set a new one. You will stay signed in.</p>
          </div>
        </div>

        <form onSubmit={submitPassword} className="grid gap-3 p-4 md:grid-cols-2">
          <div className="md:col-span-2">
            <Field label="Current password">
              <input
                type="password"
                className={inputCls}
                value={pwd.current_password}
                onChange={(e) => setPwd({ ...pwd, current_password: e.target.value })}
                required
                autoComplete="current-password"
              />
            </Field>
          </div>
          <Field label="New password">
            <input
              type="password"
              className={inputCls}
              value={pwd.new_password}
              onChange={(e) => setPwd({ ...pwd, new_password: e.target.value })}
              required
              minLength={8}
              autoComplete="new-password"
            />
          </Field>
          <Field label="Confirm new password">
            <input
              type="password"
              className={inputCls}
              value={pwd.confirm_password}
              onChange={(e) => setPwd({ ...pwd, confirm_password: e.target.value })}
              required
              minLength={8}
              autoComplete="new-password"
            />
          </Field>
          <div className="md:col-span-2 text-xs text-ink/60">
            8–72 characters. Must be different from your current password.
          </div>

          <div className="md:col-span-2 flex items-center gap-3">
            <button className={btnCls} disabled={pwdBusy}>
              {pwdBusy ? 'Changing…' : 'Change password'}
            </button>
            {pwdSaved && (
              <span className="text-xs text-green-800">Password changed.</span>
            )}
          </div>

          {pwdError && (
            <div className="md:col-span-2">
              <ErrorMsg message={pwdError} />
            </div>
          )}
        </form>
      </section>
    </div>
  );
}