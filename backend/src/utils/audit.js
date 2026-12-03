import pool from '../config/db.js';

/**
 * Record an auditable security or workflow event without interrupting the caller.
 */
export async function logAudit({
  req = null,
  userId = null,
  actorName = null,
  action,
  entityType = null,
  entityId = null,
  entityLabel = null,
  status = 'success',
  details = null,
}) {
  if (!action) return;
  const resolvedUserId = userId ?? req?.user?.id ?? null;
  const resolvedActor =
    actorName ||
    req?.user?.name ||
    req?.user?.email ||
    (resolvedUserId ? `User #${resolvedUserId}` : 'System');
  const ipAddress = req?.ip ? String(req.ip).slice(0, 64) : null;

  try {
    await pool.execute(
      `INSERT INTO audit_logs
       (user_id, actor_name, action, entity_type, entity_id, entity_label, status, details, ip_address)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        resolvedUserId,
        String(resolvedActor).slice(0, 150),
        String(action).slice(0, 80),
        entityType ? String(entityType).slice(0, 60) : null,
        Number.isInteger(Number(entityId)) ? Number(entityId) : null,
        entityLabel ? String(entityLabel).slice(0, 255) : null,
        String(status || 'success').slice(0, 40),
        details ? String(details).slice(0, 2000) : null,
        ipAddress,
      ]
    );
  } catch (err) {
    console.warn('[audit_logs]', err.message);
  }
}
