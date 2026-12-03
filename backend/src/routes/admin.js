import { Router } from 'express';
import pool from '../config/db.js';
import { authenticate, authorize } from '../middleware/auth.js';

const router = Router();
router.use(authenticate, authorize('administrator'));

router.get('/users', async (_req, res) => {
  try {
    const [rows] = await pool.execute(
      'SELECT id, name, email, role, created_at FROM users ORDER BY created_at DESC'
    );
    return res.json(rows);
  } catch {
    return res.status(500).json({ error: 'Failed to load users' });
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
