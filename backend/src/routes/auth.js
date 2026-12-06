import { Router } from 'express';
import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import pool from '../config/db.js';
import { authenticate, authorize } from '../middleware/auth.js';
import { isValidEmail } from '../utils/validators.js';
import { logAudit } from '../utils/audit.js';

const router = Router();
const SALT_ROUNDS = 12;

function signToken(user) {
  return jwt.sign(
    { id: user.id, name: user.name, email: user.email, role: user.role },
    process.env.JWT_SECRET,
    { algorithm: 'HS256', expiresIn: process.env.JWT_EXPIRES_IN || '8h' }
  );
}

// Admin-only: an authenticated administrator creates accounts.
router.post(
  '/register',
  authenticate,
  authorize('administrator'),
  async (req, res) => {
    const { name, email, password, role } = req.body ?? {};

    if (!name || typeof name !== 'string' || name.trim().length < 2 || name.trim().length > 100) {
      return res.status(400).json({ error: 'Name must be 2-100 characters' });
    }
    if (!isValidEmail(email)) {
      return res.status(400).json({ error: 'Valid email is required' });
    }
    if (typeof password !== 'string' || password.length < 8 || Buffer.byteLength(password) > 72) {
      return res.status(400).json({ error: 'Password must be 8-72 characters' });
    }

    const assignedRole = role === 'administrator' ? 'administrator' : 'assessor';
    const cleanEmail = email.trim().toLowerCase();

    try {
      const [existing] = await pool.execute('SELECT id FROM users WHERE email = ?', [cleanEmail]);
      if (existing.length > 0) {
        return res.status(409).json({ error: 'Email is already registered' });
      }

      const passwordHash = await bcrypt.hash(password, SALT_ROUNDS);
      const [result] = await pool.execute(
        'INSERT INTO users (name, email, password_hash, role) VALUES (?, ?, ?, ?)',
        [name.trim(), cleanEmail, passwordHash, assignedRole]
      );

      await logAudit({
        req,
        userId: req.user.id,
        actorName: req.user.name,
        action: 'User created',
        entityType: 'user',
        entityId: result.insertId,
        entityLabel: cleanEmail,
        details: `Created account for ${name.trim()} with role ${assignedRole}`,
      });

      return res.status(201).json({
        id: result.insertId,
        name: name.trim(),
        email: cleanEmail,
        role: assignedRole,
      });
    } catch (err) {
      if (err.code === 'ER_DUP_ENTRY') {
        return res.status(409).json({ error: 'Email is already registered' });
      }
      return res.status(500).json({ error: 'Registration failed' });
    }
  }
);

router.post('/login', async (req, res) => {
  const { email, password } = req.body ?? {};

  if (!isValidEmail(email) || typeof password !== 'string' || !password) {
    return res.status(400).json({ error: 'Email and password are required' });
  }

  try {
    const cleanEmail = email.trim().toLowerCase();
    const [rows] = await pool.execute(
      'SELECT id, name, email, password_hash, role, deactivated_at FROM users WHERE email = ?',
      [cleanEmail]
    );
    if (rows.length === 0) {
      await logAudit({
        req,
        actorName: cleanEmail,
        action: 'Sign in',
        entityType: 'auth',
        entityLabel: cleanEmail,
        status: 'failed',
        details: 'Unknown email address',
      });
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const user = rows[0];
    if (user.deactivated_at) {
      await logAudit({
        req,
        userId: user.id,
        actorName: user.name,
        action: 'Sign in',
        entityType: 'auth',
        entityId: user.id,
        entityLabel: user.email,
        status: 'failed',
        details: 'Account is deactivated',
      });
      return res.status(403).json({ error: 'Account has been deactivated' });
    }

    const match = await bcrypt.compare(password, user.password_hash);
    if (!match) {
      await logAudit({
        req,
        userId: user.id,
        actorName: user.name,
        action: 'Sign in',
        entityType: 'auth',
        entityId: user.id,
        entityLabel: user.email,
        status: 'failed',
        details: 'Incorrect password',
      });
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const token = signToken(user);

    await logAudit({
      req,
      userId: user.id,
      actorName: user.name,
      action: 'Sign in',
      entityType: 'auth',
      entityId: user.id,
      entityLabel: user.email,
      details: `Signed in as ${user.role}`,
    });

    return res.json({
      token,
      user: { id: user.id, name: user.name, email: user.email, role: user.role },
    });
  } catch {
    return res.status(500).json({ error: 'Login failed' });
  }
});

router.post('/logout', authenticate, async (req, res) => {
  await logAudit({
    req,
    action: 'Sign out',
    entityType: 'auth',
    entityId: req.user.id,
    entityLabel: req.user.email,
    details: 'User signed out',
  });
  return res.json({ message: 'Signed out' });
});

router.get('/me', authenticate, async (req, res) => {
  try {
    const [rows] = await pool.execute(
      'SELECT id, name, email, role, created_at FROM users WHERE id = ?',
      [req.user.id]
    );
    if (rows.length === 0) {
      return res.status(404).json({ error: 'User not found' });
    }
    return res.json(rows[0]);
  } catch {
    return res.status(500).json({ error: 'Failed to fetch user profile' });
  }
});

// Self-service: change your own name. Returns a fresh JWT so the new name
// is reflected everywhere immediately (the old token stays valid until it
// expires, but the frontend swaps it out).
router.post('/update-profile', authenticate, async (req, res) => {
  const { name } = req.body ?? {};

  if (!name || typeof name !== 'string' || name.trim().length < 2 || name.trim().length > 100) {
    return res.status(400).json({ error: 'Name must be 2-100 characters' });
  }

  try {
    await pool.execute('UPDATE users SET name = ? WHERE id = ?', [name.trim(), req.user.id]);

    const [rows] = await pool.execute(
      'SELECT id, name, email, role, created_at FROM users WHERE id = ?',
      [req.user.id]
    );
    const user = rows[0];
    const token = signToken(user);

    await logAudit({
      req,
      userId: user.id,
      actorName: user.name,
      action: 'Profile updated',
      entityType: 'user',
      entityId: user.id,
      entityLabel: user.email,
      details: `Name updated to ${user.name}`,
    });

    return res.json({ user, token });
  } catch (err) {
    console.error('[auth/update-profile]', err.message);
    return res.status(500).json({ error: 'Failed to update profile' });
  }
});

// Self-service: change your own password. Verifies the current password,
// validates the new one, and updates the hash. The current JWT remains valid
// (we don't revoke sessions) so the user stays signed in.
router.post('/change-password', authenticate, async (req, res) => {
  const { current_password, new_password, confirm_password } = req.body ?? {};

  if (typeof current_password !== 'string' || !current_password) {
    return res.status(400).json({ error: 'Current password is required' });
  }
  if (typeof new_password !== 'string' || new_password.length < 8 || Buffer.byteLength(new_password) > 72) {
    return res.status(400).json({ error: 'New password must be 8-72 characters' });
  }
  if (new_password !== confirm_password) {
    return res.status(400).json({ error: 'New passwords do not match' });
  }
  if (new_password === current_password) {
    return res.status(400).json({ error: 'New password must be different from current password' });
  }

  try {
    const [rows] = await pool.execute(
      'SELECT password_hash FROM users WHERE id = ?',
      [req.user.id]
    );
    if (rows.length === 0) {
      return res.status(404).json({ error: 'User not found' });
    }

    const match = await bcrypt.compare(current_password, rows[0].password_hash);
    if (!match) {
      await logAudit({
        req,
        action: 'Password change',
        entityType: 'user',
        entityId: req.user.id,
        entityLabel: req.user.email,
        status: 'failed',
        details: 'Incorrect current password',
      });
      return res.status(401).json({ error: 'Current password is incorrect' });
    }

    const newHash = await bcrypt.hash(new_password, SALT_ROUNDS);
    await pool.execute('UPDATE users SET password_hash = ? WHERE id = ?', [newHash, req.user.id]);

    await logAudit({
      req,
      action: 'Password change',
      entityType: 'user',
      entityId: req.user.id,
      entityLabel: req.user.email,
      details: 'Password changed by user',
    });

    return res.json({ message: 'Password changed' });
  } catch (err) {
    console.error('[auth/change-password]', err.message);
    return res.status(500).json({ error: 'Failed to change password' });
  }
});

export default router;