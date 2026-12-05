import jwt from 'jsonwebtoken';
import pool from '../config/db.js';

export async function authenticate(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Authentication required' });
  }

  const token = authHeader.slice(7).trim();
  let payload;
  try {
    payload = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] });
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }

  // Reject deactivated users on every request, so a deactivated user's
  // existing token stops working immediately.
  try {
    const [rows] = await pool.execute(
      'SELECT deactivated_at FROM users WHERE id = ?',
      [payload.id]
    );
    if (rows.length === 0) {
      return res.status(401).json({ error: 'User not found' });
    }
    if (rows[0].deactivated_at) {
      return res.status(401).json({ error: 'Account has been deactivated' });
    }
  } catch (err) {
    console.error('[auth middleware]', err.message);
    return res.status(500).json({ error: 'Authentication check failed' });
  }

  req.user = payload; // { id, name, email, role }
  return next();
}

export function authorize(...allowedRoles) {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({ error: 'Authentication required' });
    }
    if (!allowedRoles.includes(req.user.role)) {
      return res.status(403).json({ error: 'Forbidden: insufficient permissions' });
    }
    return next();
  };
}