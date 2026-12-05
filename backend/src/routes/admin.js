import { Router } from 'express';
import bcrypt from 'bcrypt';
import pool from '../config/db.js';
import { authenticate, authorize } from '../middleware/auth.js';
import { isValidEmail } from '../utils/validators.js';
import { logAudit } from '../utils/audit.js';

const router = Router();
router.use(authenticate, authorize('administrator'));

const SALT_ROUNDS = 12;

router.get('/users', async (_req, res) => {
  try {
    const [rows] = await pool.execute(
      'SELECT id, name, email, role, created_at, deactivated_at FROM users ORDER BY created_at DESC'
    );
    return res.json(rows);
  } catch {
    return res.status(500).json({ error: 'Failed to load users' });
  }
});

// Create a new user (admin-initiated). Mirrors the validation in routes/auth.js.
router.post('/users', async (req, res) => {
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
    console.error('[admin/users POST]', err.message);
    return res.status(500).json({ error: 'Failed to create user' });
  }
});

// Deactivate a user (soft delete). Cannot deactivate yourself.
router.post('/users/:id/deactivate', async (req, res) => {
  const targetId = Number(req.params.id);
  if (!Number.isInteger(targetId) || targetId <= 0) {
    return res.status(400).json({ error: 'Invalid user id' });
  }
  if (targetId === req.user.id) {
    return res.status(400).json({ error: 'You cannot deactivate your own account' });
  }

  try {
    const [rows] = await pool.execute(
      'SELECT id, name, email, role, deactivated_at FROM users WHERE id = ?',
      [targetId]
    );
    if (rows.length === 0) {
      return res.status(404).json({ error: 'User not found' });
    }
    if (rows[0].deactivated_at) {
      return res.status(409).json({ error: 'User is already deactivated' });
    }
    if (rows[0].role === 'administrator') {
      const [[{ activeAdmins }]] = await pool.query(
        "SELECT COUNT(*) AS activeAdmins FROM users WHERE role = 'administrator' AND deactivated_at IS NULL"
      );
      if (activeAdmins <= 1) {
        return res.status(400).json({ error: 'Cannot deactivate the last active administrator' });
      }
    }

    await pool.execute('UPDATE users SET deactivated_at = NOW() WHERE id = ?', [targetId]);

    await logAudit({
      req,
      userId: req.user.id,
      actorName: req.user.name,
      action: 'User deactivated',
      entityType: 'user',
      entityId: targetId,
      entityLabel: rows[0].email,
      details: `Deactivated account for ${rows[0].name}`,
    });

    return res.json({ id: targetId, deactivated_at: new Date().toISOString() });
  } catch (err) {
    console.error('[admin/users deactivate]', err.message);
    return res.status(500).json({ error: 'Failed to deactivate user' });
  }
});

// Reactivate a user.
router.post('/users/:id/reactivate', async (req, res) => {
  const targetId = Number(req.params.id);
  if (!Number.isInteger(targetId) || targetId <= 0) {
    return res.status(400).json({ error: 'Invalid user id' });
  }

  try {
    const [rows] = await pool.execute(
      'SELECT id, name, email, deactivated_at FROM users WHERE id = ?',
      [targetId]
    );
    if (rows.length === 0) {
      return res.status(404).json({ error: 'User not found' });
    }
    if (!rows[0].deactivated_at) {
      return res.status(409).json({ error: 'User is not deactivated' });
    }

    await pool.execute('UPDATE users SET deactivated_at = NULL WHERE id = ?', [targetId]);

    await logAudit({
      req,
      userId: req.user.id,
      actorName: req.user.name,
      action: 'User reactivated',
      entityType: 'user',
      entityId: targetId,
      entityLabel: rows[0].email,
      details: `Reactivated account for ${rows[0].name}`,
    });

    return res.json({ id: targetId, deactivated_at: null });
  } catch (err) {
    console.error('[admin/users reactivate]', err.message);
    return res.status(500).json({ error: 'Failed to reactivate user' });
  }
});

// Change a user's role. Guard: cannot demote the last active administrator.
router.patch('/users/:id', async (req, res) => {
  const targetId = Number(req.params.id);
  const { role } = req.body ?? {};

  if (!Number.isInteger(targetId) || targetId <= 0) {
    return res.status(400).json({ error: 'Invalid user id' });
  }
  if (role !== 'administrator' && role !== 'assessor') {
    return res.status(400).json({ error: 'Role must be "administrator" or "assessor"' });
  }

  try {
    const [rows] = await pool.execute(
      'SELECT id, name, email, role, deactivated_at FROM users WHERE id = ?',
      [targetId]
    );
    if (rows.length === 0) {
      return res.status(404).json({ error: 'User not found' });
    }
    if (rows[0].role === role) {
      return res.status(409).json({ error: `User already has role "${role}"` });
    }
    if (rows[0].role === 'administrator' && role === 'assessor') {
      const [[{ activeAdmins }]] = await pool.query(
        "SELECT COUNT(*) AS activeAdmins FROM users WHERE role = 'administrator' AND deactivated_at IS NULL"
      );
      if (activeAdmins <= 1) {
        return res.status(400).json({ error: 'Cannot demote the last active administrator' });
      }
    }

    await pool.execute('UPDATE users SET role = ? WHERE id = ?', [role, targetId]);

    await logAudit({
      req,
      userId: req.user.id,
      actorName: req.user.name,
      action: 'User role changed',
      entityType: 'user',
      entityId: targetId,
      entityLabel: rows[0].email,
      details: `Changed role of ${rows[0].name} from ${rows[0].role} to ${role}`,
    });

    return res.json({ id: targetId, role });
  } catch (err) {
    console.error('[admin/users PATCH]', err.message);
    return res.status(500).json({ error: 'Failed to change user role' });
  }
});

router.get('/audit-log', async (_req, res) => {
  try {
    const [rows] = await pool.execute(
      `SELECT * FROM (
        SELECT al.id,
               al.action AS event_type,
               al.entity_type,
               al.entity_id,
               CASE WHEN al.entity_type = 'finding' THEN al.entity_id ELSE NULL END AS finding_id,
               al.entity_label AS finding_title,
               COALESCE(u.name, al.actor_name, 'System') AS actor_name,
               al.status,
               al.details,
               al.ip_address,
               al.created_at AS event_at
        FROM audit_logs al
        LEFT JOIN users u ON u.id = al.user_id

        UNION ALL

        SELECT ar.id,
               'Human verification' AS event_type,
               'finding' AS entity_type,
               ar.finding_id AS entity_id,
               ar.finding_id,
               f.title AS finding_title,
               u.name AS actor_name,
               ar.decision AS status,
               ar.remarks AS details,
               NULL AS ip_address,
               ar.reviewed_at AS event_at
        FROM assessor_reviews ar
        JOIN findings f ON f.id = ar.finding_id
        JOIN users u ON u.id = ar.assessor_id
        WHERE NOT EXISTS (
          SELECT 1 FROM audit_logs al
          WHERE al.action = 'Human verification'
            AND al.entity_type = 'finding'
            AND al.entity_id = ar.finding_id
            AND ABS(TIMESTAMPDIFF(SECOND, al.created_at, ar.reviewed_at)) <= 5
        )

        UNION ALL

        SELECT al2.id,
               'AI analysis' AS event_type,
               'finding' AS entity_type,
               al2.finding_id AS entity_id,
               al2.finding_id,
               f.title AS finding_title,
               COALESCE(u.name, 'System') AS actor_name,
               'success' AS status,
               CONCAT('Model: ', al2.model) AS details,
               NULL AS ip_address,
               al2.created_at AS event_at
        FROM ai_logs al2
        JOIN findings f ON f.id = al2.finding_id
        LEFT JOIN users u ON u.id = al2.user_id
        WHERE NOT EXISTS (
          SELECT 1 FROM audit_logs al
          WHERE al.action = 'AI analysis'
            AND al.entity_type = 'finding'
            AND al.entity_id = al2.finding_id
            AND ABS(TIMESTAMPDIFF(SECOND, al.created_at, al2.created_at)) <= 5
        )
      ) events
      ORDER BY event_at DESC, id DESC
      LIMIT 300`
    );
    return res.json(rows);
  } catch (err) {
    console.error('[audit-log]', err.message);
    return res.status(500).json({ error: 'Failed to load audit log' });
  }
});

export default router;