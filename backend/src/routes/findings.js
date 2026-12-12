import { Router } from 'express';
import pool from '../config/db.js';
import { authenticate, authorize } from '../middleware/auth.js';
import { isPositiveInt, checkTargetScope } from '../utils/validators.js';
import { analyzeFinding } from '../services/ai.js';
import { logAudit } from '../utils/audit.js';

const router = Router();

router.use(authenticate);

const VALID_SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];
const VALID_DECISIONS = ['confirmed', 'false_positive', 'needs_retest', 'mitigated'];

// GET /api/findings
router.get('/', authorize('administrator', 'assessor'), async (req, res) => {
  const archived = req.query.archived === '1';
  const assessmentId = req.query.assessment_id
    ? Number(req.query.assessment_id)
    : null;

  if (assessmentId !== null && !isPositiveInt(assessmentId)) {
    return res.status(400).json({ error: 'Invalid assessment_id' });
  }

  try {
    const conditions = archived
      ? ['f.archived_at IS NOT NULL']
      : [
          'f.archived_at IS NULL',
          '(s.id IS NULL OR s.archived_at IS NULL)',
          '(a.id IS NULL OR a.archived_at IS NULL)',
        ];
    const params = [];

    if (assessmentId !== null) {
      conditions.push('s.assessment_id = ?');
      params.push(assessmentId);
    }

    const [rows] = await pool.execute(
      `SELECT
          f.*,
          s.assessment_id,
          s.target_id,
          s.scanner_type,
          t.target_url,
          a.name AS assessment_name,
          COALESCE(rc.review_count, 0) AS review_count
       FROM findings f
       LEFT JOIN scans s ON f.scan_id = s.id
       LEFT JOIN targets t ON s.target_id = t.id
       LEFT JOIN assessments a ON s.assessment_id = a.id
       LEFT JOIN (
         SELECT finding_id, COUNT(*) AS review_count
         FROM assessor_reviews
         GROUP BY finding_id
       ) rc ON rc.finding_id = f.id
       WHERE ${conditions.join(' AND ')}
       ORDER BY f.created_at DESC`,
      params
    );

    return res.json(rows);
  } catch (err) {
    console.error('[list findings]', err.message);
    return res.status(500).json({ error: 'Failed to list findings' });
  }
});

// POST /api/findings - create manual finding
router.post('/', authorize('administrator', 'assessor'), async (req, res) => {
  const {
    scan_id,
    title,
    description,
    severity = 'info',
    affected_url,
    evidence,
    remediation,
    http_method,
    affected_parameter,
    payload,
    request_evidence,
    response_evidence,
    references_text,
  } = req.body ?? {};

  const scanId = Number(scan_id);

  if (!isPositiveInt(scanId)) {
    return res.status(400).json({ error: 'Valid scan_id is required' });
  }

  if (typeof title !== 'string' || title.trim().length < 2 || title.trim().length > 200) {
    return res.status(400).json({ error: 'Title must be 2-200 characters' });
  }

  if (!VALID_SEVERITIES.includes(severity)) {
    return res.status(400).json({ error: 'Invalid severity' });
  }

  try {
    const [scanRows] = await pool.execute(
      `SELECT s.id, s.archived_at AS scan_archived_at, a.archived_at AS assessment_archived_at, t.target_url
       FROM scans s
       JOIN assessments a ON a.id = s.assessment_id
       JOIN targets t ON t.id = s.target_id
       WHERE s.id = ?`,
      [scanId]
    );

    if (!scanRows.length) {
      return res.status(404).json({ error: 'Scan not found' });
    }
    if (scanRows[0].scan_archived_at || scanRows[0].assessment_archived_at) {
      return res.status(403).json({ error: 'Cannot add findings to an archived scan or assessment' });
    }

    let resolvedUrl = affected_url ? String(affected_url).trim() : null;
    if (resolvedUrl) {
      if (resolvedUrl.startsWith('/')) {
        try {
          resolvedUrl = new URL(resolvedUrl, scanRows[0].target_url).toString();
        } catch {
          return res.status(400).json({ error: 'Invalid relative affected_url path' });
        }
      } else {
        const scope = checkTargetScope(resolvedUrl);
        if (!scope.ok) {
          return res.status(403).json({ error: `Affected URL is outside allowed scope: ${scope.error}` });
        }
        resolvedUrl = scope.url;
      }
    }

    const [insert] = await pool.execute(
      `INSERT INTO findings (
        scan_id, title, description, severity, affected_url,
        evidence, remediation, source_tool, http_method,
        affected_parameter, payload, request_evidence,
        response_evidence, references_text
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, 'Manual review', ?, ?, ?, ?, ?, ?)`,
      [
        scanId,
        title.trim(),
        description || null,
        severity,
        resolvedUrl,
        evidence || null,
        remediation || null,
        http_method || null,
        affected_parameter || null,
        payload || null,
        request_evidence || null,
        response_evidence || null,
        references_text || null,
      ]
    );

    const [created] = await pool.execute(
      'SELECT * FROM findings WHERE id = ?',
      [insert.insertId]
    );

    await logAudit({
      req,
      action: 'Manual finding created',
      entityType: 'finding',
      entityId: insert.insertId,
      entityLabel: title.trim(),
      details: `Severity: ${severity}; Scan #${scanId}`,
    });

    return res.status(201).json(created[0]);
  } catch (err) {
    console.error('[create finding]', err.message);
    return res.status(500).json({ error: 'Failed to create finding' });
  }
});

// POST /api/findings/:id/analyze
// AI analysis is advisory and never changes the human verification status.
router.post('/:id/analyze', authorize('administrator', 'assessor'), async (req, res) => {
  const findingId = Number(req.params.id);

  if (!isPositiveInt(findingId)) {
    return res.status(400).json({ error: 'Invalid finding ID' });
  }

  try {
    const [rows] = await pool.execute(
      'SELECT * FROM findings WHERE id = ? LIMIT 1',
      [findingId]
    );

    if (!rows.length) {
      return res.status(404).json({ error: `Finding #${findingId} does not exist. Refresh the Findings list and try again.` });
    }
    if (rows[0].archived_at) {
      return res.status(410).json({ error: `Finding #${findingId} is archived. Restore it before running AI analysis.` });
    }

    const analysis = await analyzeFinding(rows[0]);
    const result = analysis.result;

    await pool.execute(
      `UPDATE findings
       SET ai_explanation = ?,
           ai_classification = ?,
           ai_root_cause = ?,
           ai_triggered_fields = ?,
           ai_affected_location = ?,
           ai_reproduction_steps = ?,
           ai_severity = ?,
           ai_confidence = ?,
           ai_remediation = ?,
           ai_model = ?,
           ai_analyzed_at = NOW()
       WHERE id = ? AND archived_at IS NULL`,
      [
        result.explanation,
        result.classification || null,
        result.root_cause || null,
        JSON.stringify(result.triggered_fields || []),
        result.affected_location || null,
        JSON.stringify(result.reproduction_steps || []),
        result.severity,
        result.confidence,
        result.remediation,
        analysis.model,
        findingId,
      ]
    );

    // AI log failure must not invalidate a successfully saved analysis.
    try {
      await pool.execute(
        `INSERT INTO ai_logs
         (finding_id, user_id, model, sent_payload, redacted_prompt, response_text)
         VALUES (?, ?, ?, ?, ?, ?)`,
        [
          findingId,
          req.user.id,
          analysis.model,
          JSON.stringify(analysis.payload),
          JSON.stringify(analysis.payload),
          JSON.stringify(result),
        ]
      );
    } catch (logErr) {
      console.warn('[AI log]', logErr.message);
    }

    await logAudit({
      req,
      action: 'AI analysis',
      entityType: 'finding',
      entityId: findingId,
      entityLabel: rows[0].title,
      status: analysis.source === 'offline' ? 'fallback' : 'success',
      details: `Model: ${analysis.model}; Suggested severity: ${result.severity}; Classification: ${result.classification || 'n/a'}`,
    });

    return res.json({
      finding_id: findingId,
      ...result,
      ai_model: analysis.model,
      ai_analyzed_at: new Date().toISOString(),
      ai_errors: analysis.errors,
    });
  } catch (err) {
    console.error('[analyze finding]', err.message);
    return res.status(500).json({ error: 'Failed to analyze finding' });
  }
});

// GET /api/findings/:id/reviews
router.get('/:id/reviews', authorize('administrator', 'assessor'), async (req, res) => {
  const findingId = Number(req.params.id);

  if (!isPositiveInt(findingId)) {
    return res.status(400).json({ error: 'Invalid finding ID' });
  }

  try {
    const [rows] = await pool.execute(
      `SELECT r.*, u.name AS assessor_name
       FROM assessor_reviews r
       JOIN users u ON u.id = r.assessor_id
       WHERE r.finding_id = ?
       ORDER BY r.reviewed_at DESC, r.id DESC`,
      [findingId]
    );

    return res.json(rows);
  } catch (err) {
    console.error('[finding reviews]', err.message);
    return res.status(500).json({ error: 'Failed to load reviews' });
  }
});

// POST /api/findings/:id/reviews
router.post('/:id/reviews', authorize('administrator', 'assessor'), async (req, res) => {
  const findingId = Number(req.params.id);
  const { decision, remarks, severity } = req.body ?? {};

  if (!isPositiveInt(findingId)) {
    return res.status(400).json({ error: 'Invalid finding ID' });
  }

  if (!VALID_DECISIONS.includes(decision)) {
    return res.status(400).json({ error: 'Invalid review decision' });
  }

  if (typeof remarks !== 'string' || remarks.trim().length < 2 || remarks.length > 5000) {
    return res.status(400).json({ error: 'Review remarks must be 2-5000 characters' });
  }

  if (severity !== undefined && !VALID_SEVERITIES.includes(severity)) {
    return res.status(400).json({ error: 'Invalid severity' });
  }

  // needs_retest is a review decision; findings.status ENUM has no such value.
  // Keep the finding open until a new scan/review verifies it.
  const findingStatus = decision === 'needs_retest' ? 'open' : decision;

  let connection;

  try {
    const [existing] = await pool.execute(
      'SELECT id, title FROM findings WHERE id = ? AND archived_at IS NULL',
      [findingId]
    );

    if (!existing.length) {
      return res.status(404).json({ error: 'Finding not found' });
    }

    connection = await pool.getConnection();
    await connection.beginTransaction();

    await connection.execute(
      `INSERT INTO assessor_reviews
       (finding_id, assessor_id, decision, remarks)
       VALUES (?, ?, ?, ?)`,
      [findingId, req.user.id, decision, remarks.trim()]
    );

    await connection.execute(
      `UPDATE findings
       SET status = ? ${severity ? ', severity = ?' : ''}
       WHERE id = ?`,
      severity
        ? [findingStatus, severity, findingId]
        : [findingStatus, findingId]
    );

    await connection.commit();

    const [reviewRows] = await pool.execute(
      `SELECT r.*, u.name AS assessor_name
       FROM assessor_reviews r
       JOIN users u ON u.id = r.assessor_id
       WHERE r.finding_id = ?
       ORDER BY r.reviewed_at DESC, r.id DESC`,
      [findingId]
    );

    await logAudit({
      req,
      action: 'Human verification',
      entityType: 'finding',
      entityId: findingId,
      entityLabel: existing[0].title,
      status: decision,
      details: `${severity ? `Severity -> ${severity}; ` : ''}${remarks.trim()}`,
    });

    return res.status(201).json(reviewRows[0]);
  } catch (err) {
    if (connection) await connection.rollback();
    console.error('[submit finding review]', err.message);
    return res.status(500).json({ error: 'Failed to submit review' });
  } finally {
    if (connection) connection.release();
  }
});

// POST /api/findings/:id/archive
router.post('/:id/archive', authorize('administrator', 'assessor'), async (req, res) => {
  const findingId = Number(req.params.id);
  if (!isPositiveInt(findingId)) return res.status(400).json({ error: 'Invalid finding ID' });
  try {
    const [result] = await pool.execute(
      'UPDATE findings SET archived_at = NOW() WHERE id = ? AND archived_at IS NULL',
      [findingId]
    );
    if (!result.affectedRows) return res.status(404).json({ error: 'Finding not found or already archived' });
    await logAudit({
      req,
      action: 'Finding archived',
      entityType: 'finding',
      entityId: findingId,
      entityLabel: `Finding #${findingId}`,
      details: 'Soft-archived finding',
    });
    return res.json({ message: 'Finding archived; review and AI history retained' });
  } catch (err) {
    console.error('[archive finding]', err.message);
    return res.status(500).json({ error: 'Failed to archive finding' });
  }
});

// POST /api/findings/:id/restore
router.post('/:id/restore', authorize('administrator', 'assessor'), async (req, res) => {
  const findingId = Number(req.params.id);
  if (!isPositiveInt(findingId)) return res.status(400).json({ error: 'Invalid finding ID' });
  try {
    const [result] = await pool.execute(
      'UPDATE findings SET archived_at = NULL WHERE id = ? AND archived_at IS NOT NULL',
      [findingId]
    );
    if (!result.affectedRows) return res.status(404).json({ error: 'Archived finding not found' });
    await logAudit({
      req,
      action: 'Finding restored',
      entityType: 'finding',
      entityId: findingId,
      entityLabel: `Finding #${findingId}`,
      details: 'Restored finding from archive',
    });
    return res.json({ message: 'Finding restored' });
  } catch (err) {
    console.error('[restore finding]', err.message);
    return res.status(500).json({ error: 'Failed to restore finding' });
  }
});

export default router;