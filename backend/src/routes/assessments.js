import { Router } from 'express';
import fs from 'node:fs/promises';
import path from 'node:path';
import PDFDocument from 'pdfkit';
import pool from '../config/db.js';
import { authenticate, authorize } from '../middleware/auth.js';
import { isPositiveInt } from '../utils/validators.js';
import { logAudit } from '../utils/audit.js';

const REPORTS_DIR = path.resolve(process.cwd(), 'evidence', 'reports');

const router = Router();
const VALID_STATUSES = ['draft', 'in_progress', 'completed'];

router.use(authenticate);

function validName(name) {
  return typeof name === 'string' && name.trim().length >= 2 && name.trim().length <= 150;
}

function validDescription(d) {
  return d === null || d === undefined || (typeof d === 'string' && d.length <= 10000);
}

// ============================================================
// CREATE ASSESSMENT
// Creates an assessment and automatically assigns local DVWA.
// ============================================================
router.post('/', authorize('administrator', 'assessor'), async (req, res) => {
  const { name, description, status } = req.body ?? {};
  const configuredTargetUrl = (process.env.DVWA_TARGET_URL || 'http://localhost:8080').replace(/\/$/, '');

  if (!validName(name)) {
    return res.status(400).json({ error: 'Assessment name must be 2-150 characters' });
  }

  if (!validDescription(description)) {
    return res.status(400).json({ error: 'Invalid description' });
  }

  const assessmentStatus = status ?? 'draft';

  if (!VALID_STATUSES.includes(assessmentStatus)) {
    return res.status(400).json({ error: 'Invalid status value' });
  }

  // DVWA is the only supported target; target IDs are not client-controlled.
  const targetIds = [];
  let connection;

  try {
    connection = await pool.getConnection();
    await connection.beginTransaction();

    const [targetRows] = await connection.execute(
      'SELECT id FROM targets WHERE target_url=? LIMIT 1',
      [configuredTargetUrl]
    );

    let dvwaTargetId;

    if (targetRows.length) {
      dvwaTargetId = targetRows[0].id;
    } else {
      const [newTarget] = await connection.execute(
        `INSERT INTO targets (target_url, target_type, authorized)
         VALUES (?, 'web_app', TRUE)`,
        [configuredTargetUrl]
      );

      dvwaTargetId = newTarget.insertId;
    }

    targetIds.push(dvwaTargetId);

    const [result] = await connection.execute(
      'INSERT INTO assessments (name, description, status, created_by) VALUES (?, ?, ?, ?)',
      [name.trim(), description || null, assessmentStatus, req.user.id]
    );

    const assessmentId = result.insertId;

    for (const targetId of targetIds) {
      await connection.execute(
        'INSERT INTO assessment_targets (assessment_id, target_id) VALUES (?, ?)',
        [assessmentId, targetId]
      );
    }

    await connection.commit();

    const [rows] = await pool.execute(
      'SELECT * FROM assessments WHERE id = ?',
      [assessmentId]
    );

    await logAudit({
      req,
      action: 'Assessment created',
      entityType: 'assessment',
      entityId: assessmentId,
      entityLabel: rows[0]?.name || name.trim(),
      details: `Status: ${assessmentStatus}`,
    });

    return res.status(201).json(rows[0]);
  } catch (err) {
    if (connection) {
      await connection.rollback();
    }

    console.error('[create assessment]', err.message);
    return res.status(500).json({ error: 'Failed to create assessment' });
  } finally {
    if (connection) {
      connection.release();
    }
  }
});

// ============================================================
// LIST ASSESSMENTS
// archived=1 returns archived assessments.
// ============================================================
router.get('/', authorize('administrator', 'assessor'), async (req, res) => {
  try {
    const [rows] = await pool.execute(
      `SELECT a.*, u.name AS created_by_name
       FROM assessments a
       JOIN users u ON a.created_by = u.id
       WHERE (
  (? = 1 AND a.archived_at IS NOT NULL)
  OR
  (? = 0 AND a.archived_at IS NULL)
)
ORDER BY a.created_at DESC`,
[
  req.query.archived === '1' ? 1 : 0,
  req.query.archived === '1' ? 1 : 0
]
    );

    return res.json(rows);
  } catch (err) {
    console.error('[list assessments]', err.message);
    return res.status(500).json({ error: 'Failed to list assessments' });
  }
});

// ============================================================
// UPDATE ASSESSMENT
// ============================================================
router.put('/:id', authorize('administrator', 'assessor'), async (req, res) => {
  const assessmentId = Number(req.params.id);
  const { name, description, status } = req.body ?? {};

  if (!isPositiveInt(assessmentId)) {
    return res.status(400).json({ error: 'Invalid assessment ID' });
  }

  if (name !== undefined && !validName(name)) {
    return res.status(400).json({ error: 'Assessment name must be 2-150 characters' });
  }

  if (!validDescription(description)) {
    return res.status(400).json({ error: 'Invalid description' });
  }

  if (status !== undefined && !VALID_STATUSES.includes(status)) {
    return res.status(400).json({ error: 'Invalid status value' });
  }

  try {
    const [existing] = await pool.execute(
      'SELECT * FROM assessments WHERE id = ?',
      [assessmentId]
    );

    if (existing.length === 0) {
      return res.status(404).json({ error: 'Assessment not found' });
    }
    if (existing[0].archived_at) {
      return res.status(403).json({ error: 'Archived assessments cannot be edited. Restore the assessment first.' });
    }

    const updatedName = name !== undefined ? name.trim() : existing[0].name;
    const updatedDescription = description !== undefined ? description : existing[0].description;
    const updatedStatus = status ?? existing[0].status;

    await pool.execute(
      'UPDATE assessments SET name = ?, description = ?, status = ? WHERE id = ?',
      [updatedName, updatedDescription, updatedStatus, assessmentId]
    );

    const [rows] = await pool.execute(
      'SELECT * FROM assessments WHERE id = ?',
      [assessmentId]
    );

    await logAudit({
      req,
      action: 'Assessment updated',
      entityType: 'assessment',
      entityId: assessmentId,
      entityLabel: updatedName,
      details: `Status: ${updatedStatus}`,
    });

    return res.json(rows[0]);
  } catch (err) {
    console.error('[update assessment]', err.message);
    return res.status(500).json({ error: 'Failed to update assessment' });
  }
});

// ============================================================
// ARCHIVE ASSESSMENT
// Soft archive only. Assessment data and relationships are retained.
// ============================================================
router.post('/:id/archive', authorize('administrator', 'assessor'), async (req, res) => {
  const assessmentId = Number(req.params.id);

  if (!isPositiveInt(assessmentId)) {
    return res.status(400).json({ error: 'Invalid assessment ID' });
  }

  try {
    const [result] = await pool.execute(
      `UPDATE assessments
       SET status_before_archive = status,
           status = 'archived',
           archived_at = NOW()
       WHERE id = ? AND archived_at IS NULL`,
      [assessmentId]
    );

    if (result.affectedRows === 0) {
      return res.status(404).json({ error: 'Assessment not found or already archived' });
    }

    await logAudit({
      req,
      action: 'Assessment archived',
      entityType: 'assessment',
      entityId: assessmentId,
      entityLabel: `Assessment #${assessmentId}`,
      details: 'Soft-archived assessment',
    });

    return res.json({ message: 'Assessment archived; all records retained' });
  } catch (err) {
    console.error('[archive assessment]', err);
    return res.status(500).json({ error: 'Failed to archive assessment' });
  }
});

// ============================================================
// RESTORE ASSESSMENT
// Restores a soft-archived assessment without deleting any data.
// ============================================================
router.post('/:id/restore', authorize('administrator', 'assessor'), async (req, res) => {
  const assessmentId = Number(req.params.id);

  if (!isPositiveInt(assessmentId)) {
    return res.status(400).json({ error: 'Invalid assessment ID' });
  }

  try {
    const [result] = await pool.execute(
      `UPDATE assessments
       SET status = COALESCE(status_before_archive, 'draft'),
           status_before_archive = NULL,
           archived_at = NULL
       WHERE id = ? AND archived_at IS NOT NULL`,
      [assessmentId]
    );

    if (!result.affectedRows) {
      return res.status(404).json({ error: 'Archived assessment not found' });
    }

    const [rows] = await pool.execute(
      'SELECT * FROM assessments WHERE id = ?',
      [assessmentId]
    );

    await logAudit({
      req,
      action: 'Assessment restored',
      entityType: 'assessment',
      entityId: assessmentId,
      entityLabel: rows[0]?.name || `Assessment #${assessmentId}`,
      details: `Restored with status ${rows[0]?.status || 'draft'}`,
    });

    return res.json(rows[0]);
  } catch (err) {
    console.error('[restore assessment]', err);
    return res.status(500).json({ error: 'Failed to restore assessment' });
  }
});

// ============================================================
// ASSESSMENT DASHBOARD COUNTS
// ============================================================
router.get('/:id/dashboard', authorize('administrator', 'assessor'), async (req, res) => {
  const assessmentId = Number(req.params.id);

  if (!isPositiveInt(assessmentId)) {
    return res.status(400).json({ error: 'Invalid assessment ID' });
  }

  try {
    const [sevRows] = await pool.execute(
      `SELECT f.severity, COUNT(*) AS count
       FROM findings f
       JOIN scans s ON f.scan_id = s.id
       WHERE s.assessment_id = ?
         AND f.archived_at IS NULL
         AND s.archived_at IS NULL
       GROUP BY f.severity`,
      [assessmentId]
    );

    const [catRows] = await pool.execute(
      `SELECT f.category, COUNT(*) AS count
       FROM findings f
       JOIN scans s ON f.scan_id = s.id
       WHERE s.assessment_id = ?
         AND f.archived_at IS NULL
         AND s.archived_at IS NULL
       GROUP BY f.category
       ORDER BY count DESC`,
      [assessmentId]
    );

    const [statusRows] = await pool.execute(
      `SELECT f.status, COUNT(*) AS count
       FROM findings f
       JOIN scans s ON f.scan_id = s.id
       WHERE s.assessment_id = ?
         AND f.archived_at IS NULL
         AND s.archived_at IS NULL
       GROUP BY f.status`,
      [assessmentId]
    );

    const bySeverity = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0
    };

    for (const r of sevRows) {
      bySeverity[r.severity] = Number(r.count);
    }

    const byStatus = {
      open: 0,
      confirmed: 0,
      false_positive: 0,
      mitigated: 0
    };

    for (const r of statusRows) {
      byStatus[r.status] = Number(r.count);
    }

    const byCategory = catRows.map(r => ({
      category: r.category,
      count: Number(r.count)
    }));

    const totalFindings = Object.values(byStatus).reduce((a, b) => a + b, 0);

    return res.json({
      totalFindings,
      bySeverity,
      byCategory,
      byStatus
    });
  } catch (err) {
    console.error('[assessment dashboard]', err.message);
    return res.status(500).json({ error: 'Failed to load dashboard counts' });
  }
});

// ============================================================
// PDF REPORT
// Exports confirmed findings only and buffers the PDF safely.
// ============================================================
router.get('/:id/report', authorize('administrator', 'assessor'), async (req, res) => {
  const assessmentId = Number(req.params.id);

  if (!isPositiveInt(assessmentId)) {
    return res.status(400).json({ error: 'Invalid assessment ID' });
  }

  // PDFKit's built-in Helvetica fonts use WinAnsi. Scanner output can contain
  // Unicode punctuation, symbols, or control characters that otherwise crash
  // PDF generation with an encoding error. Normalize unsupported characters.
  const safeText = (value, max = 4000) => {
    if (value === null || value === undefined || value === '') return 'N/A';
    let text;
    try {
      text = typeof value === 'string' ? value : JSON.stringify(value);
    } catch {
      text = String(value);
    }
    return String(text)
      .replace(/[\u2018\u2019]/g, "'")
      .replace(/[\u201C\u201D]/g, '"')
      .replace(/[\u2013\u2014]/g, '-')
      .replace(/\u2022/g, '*')
      .replace(/\u2192/g, '->')
      .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, ' ')
      .replace(/[^\u0000-\u00FF]/g, '?')
      .slice(0, max);
  };

  try {
    const [assessments] = await pool.execute(
      'SELECT * FROM assessments WHERE id = ?',
      [assessmentId]
    );

    if (!assessments.length) {
      return res.status(404).json({ error: 'Assessment not found' });
    }

    const assessment = assessments[0];

    const [targets] = await pool.execute(
      `SELECT t.target_url, t.target_type, t.authorized
       FROM targets t
       JOIN assessment_targets at ON at.target_id = t.id
       WHERE at.assessment_id = ? AND t.archived_at IS NULL`,
      [assessmentId]
    );

    const [findings] = await pool.execute(
      `SELECT f.*
       FROM findings f
       JOIN scans s ON s.id = f.scan_id
       WHERE s.assessment_id = ?
         AND f.status = 'confirmed'
         AND f.archived_at IS NULL
         AND s.archived_at IS NULL
       ORDER BY
         FIELD(f.severity, 'critical', 'high', 'medium', 'low', 'info'),
         f.id ASC`,
      [assessmentId]
    );

    const [statusCounts] = await pool.execute(
      `SELECT f.status, COUNT(*) AS count
       FROM findings f
       JOIN scans s ON s.id = f.scan_id
       WHERE s.assessment_id = ?
         AND f.archived_at IS NULL
         AND s.archived_at IS NULL
       GROUP BY f.status`,
      [assessmentId]
    );

    const reviewsByFinding = new Map();
    if (findings.length > 0) {
      const findingIds = findings.map((f) => f.id);
      const placeholders = findingIds.map(() => '?').join(',');
      const [reviewRows] = await pool.execute(
        `SELECT ar.finding_id, ar.decision, ar.remarks, ar.reviewed_at, u.name AS assessor_name
         FROM assessor_reviews ar
         JOIN users u ON u.id = ar.assessor_id
         WHERE ar.finding_id IN (${placeholders})
         ORDER BY ar.reviewed_at DESC, ar.id DESC`,
        findingIds
      );
      for (const r of reviewRows) {
        if (!reviewsByFinding.has(r.finding_id)) reviewsByFinding.set(r.finding_id, []);
        reviewsByFinding.get(r.finding_id).push(r);
      }
    }

    const [scans] = await pool.execute(
      `SELECT scanner_type, status, started_at, completed_at,
              duration_ms, error_message
       FROM scans
       WHERE assessment_id = ?
         AND archived_at IS NULL
       ORDER BY id`,
      [assessmentId]
    );

    let toolRuns = [];
    try {
      const [rows] = await pool.execute(
        `SELECT tr.tool_name, tr.status, tr.tool_version,
                tr.command_config, tr.started_at, tr.completed_at,
                tr.duration_ms, tr.error_message
         FROM tool_runs tr
         JOIN scans s ON s.id = tr.scan_id
         WHERE s.assessment_id = ?
           AND s.archived_at IS NULL
         ORDER BY tr.id`,
        [assessmentId]
      );
      toolRuns = rows;
    } catch (toolLogError) {
      console.warn('[PDF report] tool_runs unavailable:', toolLogError.message);
    }

    const confirmedBySev = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const f of findings) {
      if (confirmedBySev[f.severity] !== undefined) confirmedBySev[f.severity] += 1;
    }
    const statusTotals = { open: 0, confirmed: 0, false_positive: 0, mitigated: 0 };
    for (const r of statusCounts) {
      if (statusTotals[r.status] !== undefined) statusTotals[r.status] = Number(r.count || 0);
    }
    const totalAllFindings = Object.values(statusTotals).reduce((sum, c) => sum + c, 0);

        // Build the PDF in memory before sending the response.
    const pdfBuffer = await new Promise((resolve, reject) => {
      const doc = new PDFDocument({
        margin: 48,
        size: 'A4',
        bufferPages: true,   // enables "Page X of Y" at the end
      });
      const chunks = [];

      doc.on('data', (chunk) => chunks.push(chunk));
      doc.on('error', reject);
      doc.on('end', () => resolve(Buffer.concat(chunks)));

      // ---- Design tokens (same palette as the app) ----
      const C = {
        canvas: '#F5F0E8',
        surface: '#E9E0D5',
        accent: '#6B263D',
        ink: '#332D30',
        line: '#D3C7B8',
        divider: '#E4DCD2',
        muted: '#796D6F',
        paleText: '#FBF9F5',
        severity: {
          critical: '#7E1E2D',
          high: '#B84A4A',
          medium: '#C38A35',
          low: '#A9A044',
          info: '#87939B',
        },
        status: {
          confirmed: '#365B35',
          false_positive: '#8A3434',
          mitigated: '#655C5C',
          open: '#76551C',
        },
      };

      const PW = doc.page.width;
      const PH = doc.page.height;
      const M = doc.page.margins.left;
      const CW = PW - M * 2;

      // ---- Small drawing helpers ----

      const severityLabel = (sev) =>
        String(sev || 'info')[0].toUpperCase() + String(sev || 'info').slice(1);

      const drawBadge = (text, color, x, y, opts = {}) => {
        const fontSize = opts.fontSize || 8;
        const padX = 6;
        const h = fontSize + 6;
        doc.fontSize(fontSize).font('Helvetica-Bold');
        const w = doc.widthOfString(text) + padX * 2;
        doc.save()
          .roundedRect(x, y, w, h, 2).fill(color)
          .fillColor(C.paleText).text(text, x + padX, y + 3, { lineBreak: false })
          .restore();
        return w;
      };

      const sectionHeading = (title) => {
        doc.moveDown(1);
        doc.fontSize(14).font('Helvetica-Bold').fillColor(C.ink)
          .text(title, M, doc.y, { width: CW });
        const y = doc.y + 4;
        doc.moveTo(M, y).lineTo(M + CW, y).strokeColor(C.line).stroke();
        doc.moveDown(0.6);
        doc.fillColor(C.ink).fontSize(10).font('Helvetica');
      };

      const kicker = (text) => {
        doc.moveDown(0.3);
        doc.fontSize(8).font('Helvetica-Bold').fillColor(C.muted)
          .text(String(text).toUpperCase(), M, doc.y, { width: CW, characterSpacing: 0.5 });
        doc.moveDown(0.15);
        doc.fontSize(10).font('Helvetica').fillColor(C.ink);
      };

      const body = (text, opts = {}) => {
        doc.fontSize(opts.size || 10).font('Helvetica')
          .fillColor(opts.color || C.ink)
          .text(safeText(text, opts.max || 4000), { width: CW, align: opts.align || 'left' });
      };

      const keyValueGrid = (rows) => {
        // 2-column grid: label on left half, value on right
        const colGap = 16;
        const colW = (CW - colGap) / 2;
        const rowH = 34;
        let col = 0;
        let y = doc.y;
        for (const [label, value] of rows) {
          const x = M + col * (colW + colGap);
          doc.fontSize(7).font('Helvetica-Bold').fillColor(C.muted)
            .text(label.toUpperCase(), x, y, { width: colW, characterSpacing: 0.5 });
          doc.fontSize(9).font('Courier').fillColor(C.ink)
            .text(safeText(value, 300), x, y + 11, { width: colW });
          col += 1;
          if (col === 2) {
            col = 0;
            y += rowH;
          }
        }
        doc.x = M;
        doc.y = y + (col > 0 ? rowH : 0);
      };

      const rule = () => {
        doc.moveDown(0.4);
        doc.moveTo(M, doc.y).lineTo(M + CW, doc.y).strokeColor(C.divider).stroke();
        doc.moveDown(0.4);
      };

      const ensureSpace = (needed = 80) => {
        if (doc.y + needed > PH - 60) doc.addPage();
      };

      // ============================================================
      // COVER PAGE
      // ============================================================
      // Full-bleed accent header
      doc.rect(0, 0, PW, 200).fill(C.accent);
      doc.fillColor(C.paleText).fontSize(30).font('Helvetica-Bold')
        .text('VulneraLens', M, 70);
      doc.fontSize(12).font('Helvetica')
        .text('Security Assessment Report', M, 108);
      doc.fontSize(9).fillColor(C.paleText).fillOpacity(0.85)
        .text('AI-Assisted Web Application Security Assessment', M, 130);
      doc.fillOpacity(1);

      // Assessment name below the header band
      doc.fillColor(C.ink).fontSize(22).font('Helvetica-Bold')
        .text(safeText(assessment.name, 200), M, 240, { width: CW });
      doc.fillColor(C.muted).fontSize(11).font('Helvetica')
        .text(`Assessment #${assessmentId}`, M, doc.y + 4);

      // Metadata block
      doc.moveDown(2);
      const coverMetaY = doc.y;
      const coverMeta = [
        ['Status', safeText(assessment.status)],
        ['Prepared by', safeText(assessment.created_by_name || 'VulneraLens user')],
        ['Generated', new Date().toLocaleString()],
        ['Confirmed findings', `${findings.length} of ${totalAllFindings}`],
      ];
      let cy = coverMetaY;
      for (const [k, v] of coverMeta) {
        doc.fontSize(8).font('Helvetica-Bold').fillColor(C.muted)
          .text(k.toUpperCase(), M, cy, { width: 200, characterSpacing: 0.5 });
        doc.fontSize(11).font('Helvetica').fillColor(C.ink)
          .text(v, M + 160, cy, { width: CW - 160 });
        cy += 22;
      }

      // Footer band on cover
      doc.fontSize(8).fillColor(C.muted)
        .text('CONFIDENTIAL — Authorized testing only. This report contains findings from a deliberately-vulnerable lab target.',
          M, PH - 80, { width: CW, align: 'center' });

      // ============================================================
      // PAGE 2 — Executive summary
      // ============================================================
      doc.addPage();

      sectionHeading('Executive Summary');
      body(
        `This report contains ${findings.length} confirmed finding${findings.length === 1 ? '' : 's'} out of ${totalAllFindings} active findings recorded for this assessment. Only findings that have been explicitly confirmed by a human assessor are included. Pending, rejected, and mitigated findings are excluded.`
      );

      // Severity breakdown with colored bars
      doc.moveDown(0.8);
      kicker('Confirmed findings by severity');
      const sevOrder = ['critical', 'high', 'medium', 'low', 'info'];
      const maxCount = Math.max(1, ...sevOrder.map((s) => confirmedBySev[s] || 0));
      const barMaxW = CW - 130;
      for (const sev of sevOrder) {
        const count = confirmedBySev[sev] || 0;
        const y = doc.y;
        doc.circle(M + 5, y + 6, 4).fill(C.severity[sev]);
        doc.fillColor(C.ink).fontSize(10).font('Helvetica')
          .text(severityLabel(sev), M + 18, y, { width: 90 });
        doc.rect(M + 110, y + 3, barMaxW, 8).fill('#EAE3DA');
        if (count > 0) {
          doc.rect(M + 110, y + 3, barMaxW * (count / maxCount), 8).fill(C.severity[sev]);
        }
        doc.fillColor(C.ink).fontSize(10).font('Helvetica-Bold')
          .text(String(count), M + CW - 30, y, { width: 30, align: 'right' });
        doc.moveDown(0.9);
      }

      // Status breakdown as a compact strip
      doc.moveDown(0.4);
      kicker('All active findings by status');
      const statusStrip = [
        ['Pending review', statusTotals.open, C.status.open],
        ['Confirmed', statusTotals.confirmed, C.status.confirmed],
        ['Rejected', statusTotals.false_positive, C.status.false_positive],
        ['Mitigated', statusTotals.mitigated, C.status.mitigated],
      ];
      const stripColW = CW / 4;
      const stripY = doc.y;
      statusStrip.forEach(([label, count, color], i) => {
        const x = M + i * stripColW;
        doc.rect(x, stripY, stripColW - 8, 4).fill(color);
        doc.fontSize(16).font('Helvetica-Bold').fillColor(C.ink)
          .text(String(count), x, stripY + 12, { width: stripColW - 8 });
        doc.fontSize(8).font('Helvetica').fillColor(C.muted)
          .text(label.toUpperCase(), x, stripY + 32, { width: stripColW - 8, characterSpacing: 0.5 });
      });
      doc.y = stripY + 50;

      // ============================================================
      // Scope + metadata
      // ============================================================
      sectionHeading('Target & Scope');
      if (!targets.length) {
        body('No linked target records.');
      } else {
        keyValueGrid(
          targets.flatMap((t, i) => [
            [`Target ${i + 1}`, t.target_url],
            ['Type / authorized', `${t.target_type} · ${t.authorized ? 'Yes' : 'No'}`],
          ])
        );
      }
      if (assessment.description) {
        kicker('Description');
        body(assessment.description, { align: 'justify' });
      }

      sectionHeading('Assessment Methodology');
      body('This assessment followed an authorized, non-destructive lab testing workflow:', { size: 9 });
      doc.moveDown(0.3);
      const methodology = [
        'Scope Definition — testing was strictly limited to the authorized DVWA target boundary (ALLOWED_TARGET_HOSTS).',
        'Reconnaissance & Discovery — DNS address resolution and Nmap service/port enumeration.',
        'Automated Web & Server Scanning — authenticated OWASP ZAP spider + active scan and Nikto server checks.',
        'AI-Assisted Triage — sensitive credentials and cookies were redacted prior to any advisory AI explanation or remediation guidance.',
        'Human Verification & Reporting — every finding requires assessor validation before inclusion in this confirmed-only report.',
      ];
      for (const step of methodology) {
        doc.fontSize(9).fillColor(C.ink)
          .text(`· ${step}`, M + 6, doc.y, { width: CW - 6, align: 'justify' });
        doc.moveDown(0.15);
      }
      doc.moveDown(0.3);
      doc.fontSize(8).fillColor(C.muted)
        .text('Framework references: OWASP Top 10 (2021), OWASP Web Security Testing Guide (WSTG v4.2), MITRE CWE, NIST SP 800-115.',
          M, doc.y, { width: CW });

      // ============================================================
      // Scan summary & tool runs (compact, table-like)
      // ============================================================
      sectionHeading('Scan Summary');
      if (!scans.length) {
        body('No scans recorded.');
      } else {
        body(`Total active scan runs: ${scans.length}`, { size: 10 });
        doc.moveDown(0.3);
        for (const scan of scans) {
          ensureSpace(30);
          const y = doc.y;
          doc.fontSize(9).font('Helvetica-Bold').fillColor(C.ink)
            .text(safeText(scan.scanner_type), M, y, { width: CW - 100 });
          doc.fontSize(9).font('Helvetica').fillColor(C.muted)
            .text(safeText(scan.status), M + CW - 100, y, { width: 100, align: 'right' });
          doc.fontSize(8).fillColor(C.muted)
            .text(
              `Started ${safeText(scan.started_at)}  ·  Completed ${safeText(scan.completed_at)}  ·  Duration ${scan.duration_ms ?? 'N/A'} ms`,
              M, y + 12, { width: CW }
            );
          if (scan.error_message) {
            doc.fillColor(C.severity.high).fontSize(8)
              .text(`Error: ${safeText(scan.error_message, 400)}`, M, doc.y, { width: CW });
          }
          doc.moveDown(0.35);
        }
      }

      sectionHeading('Tool Execution Details');
      if (!toolRuns.length) {
        body('No individual tool execution records found.');
      } else {
        for (const tool of toolRuns) {
          ensureSpace(50);
          const y = doc.y;
          doc.fontSize(10).font('Helvetica-Bold').fillColor(C.ink)
            .text(safeText(tool.tool_name), M, y, { width: CW - 120 });
          if (tool.tool_version) {
            doc.fontSize(8).font('Courier').fillColor(C.muted)
              .text(safeText(tool.tool_version, 60), M + CW - 120, y + 1, { width: 120, align: 'right' });
          }
          doc.fontSize(8).font('Helvetica').fillColor(C.muted)
            .text(
              `Status: ${safeText(tool.status)}  ·  Duration: ${tool.duration_ms ?? 'N/A'} ms`,
              M, y + 14, { width: CW }
            );
          if (tool.command_config) {
            doc.fontSize(8).font('Courier').fillColor(C.ink)
              .text(safeText(tool.command_config, 400), M + 6, doc.y, { width: CW - 6 });
          }
          if (tool.error_message) {
            doc.fontSize(8).font('Helvetica').fillColor(C.severity.high)
              .text(`Error: ${safeText(tool.error_message, 400)}`, M, doc.y, { width: CW });
          }
          doc.moveDown(0.4);
        }
      }

      // ============================================================
      // FINDINGS
      // ============================================================
      doc.addPage();
      sectionHeading('Confirmed Findings');

      if (!findings.length) {
        body('No confirmed findings were recorded for this assessment.');
      }

      findings.forEach((finding, index) => {
        ensureSpace(200);

        // Divider between findings (except before the first)
        if (index > 0) rule();

        // Header: severity badge + title
        const headerY = doc.y;
        drawBadge(String(finding.severity || 'info').toUpperCase(),
          C.severity[finding.severity] || C.severity.info,
          M, headerY, { fontSize: 9 });
        doc.fontSize(14).font('Helvetica-Bold').fillColor(C.ink)
          .text(`${index + 1}. ${safeText(finding.title, 200)}`, M + 62, headerY - 2, { width: CW - 62 });
        doc.moveDown(0.4);

        // Status row
        const statusY = doc.y;
        drawBadge(String(finding.status || 'confirmed').toUpperCase(),
          C.status[finding.status] || C.status.confirmed,
          M, statusY, { fontSize: 7 });
        doc.fontSize(8).fillColor(C.muted)
          .text(
            `Source: ${safeText(finding.source_tool || finding.scanner_type || 'Scan')}   ·   Scan #${finding.scan_id}   ·   Severity: ${severityLabel(finding.severity)}`,
            M + 90, statusY + 1, { width: CW - 90 }
          );
        doc.moveDown(0.7);

        // Metadata grid (endpoint / parameter / payload / scan)
        const metaRows = [
          ['Endpoint', `${finding.http_method || 'HTTP'} ${finding.affected_url || 'Not captured'}`],
          ['Parameter', finding.affected_parameter || 'Not captured'],
          ['Captured payload', finding.payload || 'Not captured'],
          ['Affected location', finding.ai_affected_location || finding.affected_url || 'Not established'],
        ];
        kicker('Captured metadata');
        keyValueGrid(metaRows);

        // AI Analysis box
        if (finding.ai_explanation) {
          doc.moveDown(0.5);
          const boxStartY = doc.y;
          const innerPad = 10;

          // Header bar (accent background, like the app's AiPanel)
          doc.rect(M, doc.y, CW, 20).fill(C.accent);
          doc.fillColor(C.paleText).fontSize(8).font('Helvetica-Bold')
            .text('AI ANALYSIS', M + innerPad, doc.y + 6, { lineBreak: false, characterSpacing: 0.8 })
            .font('Helvetica').fontSize(8).fillOpacity(0.85)
            .text('Advisory interpretation — assessor must verify',
              M + innerPad + 80, doc.y - 10, { lineBreak: false });
          doc.fillOpacity(1);
          doc.moveDown(0.4);

          // classification + confidence strip
          const classLine = [];
          if (finding.ai_classification) {
            classLine.push(finding.ai_classification.replaceAll('_', ' '));
          }
          if (finding.ai_model) classLine.push(`model: ${finding.ai_model}`);
          if (finding.ai_confidence) classLine.push(`confidence: ${finding.ai_confidence}`);
          if (classLine.length) {
            doc.fontSize(8).font('Helvetica-Bold').fillColor(C.muted)
              .text(classLine.join(' · ').toUpperCase(), M + innerPad, doc.y, { width: CW - innerPad * 2, characterSpacing: 0.5 });
            doc.moveDown(0.2);
          }

          // explanation
          doc.fontSize(9).font('Helvetica').fillColor(C.ink)
            .text(safeText(finding.ai_explanation, 3000),
              M + innerPad, doc.y, { width: CW - innerPad * 2, align: 'justify' });
          doc.moveDown(0.3);

          if (finding.ai_root_cause) {
            doc.fontSize(8).font('Helvetica-Bold').fillColor(C.muted)
              .text('LIKELY ROOT CAUSE', M + innerPad, doc.y, { characterSpacing: 0.5 });
            doc.fontSize(9).font('Helvetica').fillColor(C.ink)
              .text(safeText(finding.ai_root_cause, 1500), M + innerPad, doc.y + 10, { width: CW - innerPad * 2, align: 'justify' });
            doc.moveDown(0.3);
          }

          if (finding.ai_triggered_fields) {
            doc.fontSize(8).font('Helvetica-Bold').fillColor(C.muted)
              .text('TRIGGERED FIELDS', M + innerPad, doc.y, { characterSpacing: 0.5 });
            doc.fontSize(9).font('Courier').fillColor(C.ink)
              .text(safeText(finding.ai_triggered_fields, 800), M + innerPad, doc.y + 10, { width: CW - innerPad * 2 });
            doc.moveDown(0.3);
          }

          // Severity comparison
          if (finding.ai_severity) {
            doc.fontSize(8).font('Helvetica-Bold').fillColor(C.muted)
              .text('SEVERITY COMPARISON', M + innerPad, doc.y, { characterSpacing: 0.5 });
            doc.moveDown(0.15);
            const compY = doc.y;
            drawBadge(`Scanner ${severityLabel(finding.severity).toUpperCase()}`,
              C.severity[finding.severity] || C.severity.info, M + innerPad, compY, { fontSize: 7 });
            doc.fontSize(9).fillColor(C.muted).text('vs', M + innerPad + 115, compY + 2, { lineBreak: false });
            drawBadge(`AI ${severityLabel(finding.ai_severity).toUpperCase()}`,
              C.severity[finding.ai_severity] || C.severity.info, M + innerPad + 135, compY, { fontSize: 7 });
            if (finding.ai_severity !== finding.severity) {
              doc.fontSize(8).font('Helvetica-Bold').fillColor(C.status.false_positive)
                .text('DIFFERS', M + innerPad + 220, compY + 3, { lineBreak: false });
            }
            doc.moveDown(0.5);
          }

          // remediation
          if (finding.ai_remediation) {
            doc.fontSize(8).font('Helvetica-Bold').fillColor(C.muted)
              .text('SUGGESTED REMEDIATION', M + innerPad, doc.y, { characterSpacing: 0.5 });
            doc.moveDown(0.15);
            const steps = String(finding.ai_remediation)
              .split('\n')
              .map((l) => l.replace(/^\s*\d+[.)]\s*/, '').trim())
              .filter(Boolean);
            for (const line of steps) {
              doc.fontSize(9).font('Helvetica').fillColor(C.ink)
                .text(`· ${safeText(line, 600)}`, M + innerPad + 6, doc.y, { width: CW - innerPad * 2 - 6 });
              doc.moveDown(0.15);
            }
          }

          // Close the box: left rule to visually mark the whole AI section
          doc.moveDown(0.4);
          const boxEndY = doc.y;
          doc.save()
            .strokeColor(C.accent).lineWidth(2)
            .moveTo(M, boxStartY + 20).lineTo(M, boxEndY).stroke()
            .restore();
          doc.x = M;
          doc.moveDown(0.5);
        }

        // Scanner description
        if (finding.description) {
          kicker('Scanner description');
          body(finding.description, { align: 'justify' });
        }

        // Evidence (monospace, framed)
        const hasEvidence = finding.evidence || finding.request_evidence || finding.response_evidence;
        if (hasEvidence) {
          kicker('Scanner evidence');
          const evidenceBlocks = [
            ['Raw scanner evidence', finding.evidence, 1500],
            ['Request evidence (redacted)', finding.request_evidence, 2000],
            ['Response evidence (redacted)', finding.response_evidence, 2000],
          ].filter(([, v]) => v);
          for (const [label, value, max] of evidenceBlocks) {
            ensureSpace(60);
            doc.fontSize(8).font('Helvetica-Bold').fillColor(C.muted)
              .text(label.toUpperCase(), M, doc.y, { characterSpacing: 0.5 });
            doc.moveDown(0.1);
            doc.fontSize(8).font('Courier').fillColor(C.ink)
              .text(safeText(value, max), M + 6, doc.y, { width: CW - 6 });
            doc.moveDown(0.3);
          }
        }

        // Assessor verification
        const reviews = reviewsByFinding.get(finding.id) || [];
        if (reviews.length > 0) {
          kicker('Assessor verification');
          for (const r of reviews.slice(0, 3)) {
            const y = doc.y;
            drawBadge(String(r.decision || 'confirmed').toUpperCase(),
              C.status[r.decision] || C.status.confirmed, M, y, { fontSize: 7 });
            doc.fontSize(9).font('Helvetica-Bold').fillColor(C.ink)
              .text(safeText(r.assessor_name || 'Assessor'), M + 90, y, { lineBreak: false });
            doc.fontSize(8).font('Helvetica').fillColor(C.muted)
              .text(safeText(r.reviewed_at), M + 220, y + 1, { lineBreak: false });
            doc.moveDown(0.3);
            if (r.remarks) {
              doc.fontSize(9).font('Helvetica').fillColor(C.ink)
                .text(safeText(r.remarks, 800), M + 6, doc.y, { width: CW - 6, align: 'justify' });
              doc.moveDown(0.3);
            }
          }
        }

        // Scanner remediation (fallback if AI has none)
        if (!finding.ai_remediation && finding.remediation) {
          kicker('Remediation');
          body(finding.remediation, { align: 'justify' });
        }

        if (finding.references_text) {
          kicker('References');
          doc.fontSize(8).font('Courier').fillColor(C.ink)
            .text(safeText(finding.references_text, 800), M, doc.y, { width: CW });
          doc.moveDown(0.3);
        }
      });

      // ============================================================
      // FOOTERS on every page (page number + confidentiality)
      // ============================================================
      const range = doc.bufferedPageRange();
      const totalPages = range.count;
      for (let i = 0; i < totalPages; i++) {
        doc.switchToPage(i);
        const footerY = PH - 40;
        doc.fontSize(8).fillColor(C.muted).font('Helvetica')
          .text(
            `VulneraLens · ${safeText(assessment.name, 80)} · Confidential — authorized testing only`,
            M, footerY, { width: CW - 60, align: 'left' }
          );
        doc.fontSize(8).fillColor(C.muted)
          .text(`Page ${i + 1} of ${totalPages}`,
            M + CW - 60, footerY, { width: 60, align: 'right' });
        // Thin rule above the footer
        doc.moveTo(M, footerY - 4).lineTo(M + CW, footerY - 4)
          .strokeColor(C.divider).stroke();
      }

      // Cover page shouldn't have the footer (nice touch)
      doc.switchToPage(0);
      doc.rect(0, PH - 60, PW, 60).fill('#FFFFFF'); // paint over the footer we just drew
      doc.fontSize(8).fillColor(C.muted)
        .text('CONFIDENTIAL — Authorized testing only. This report contains findings from a deliberately-vulnerable lab target.',
          M, PH - 80, { width: CW, align: 'center' });

      doc.end();
    });

    // Record generated report metadata in reports table without blocking export on filesystem/log errors.
    try {
      await fs.mkdir(REPORTS_DIR, { recursive: true });
      const reportFile = path.join(REPORTS_DIR, `vulneralens-report-${assessmentId}-${Date.now()}.pdf`);
      await fs.writeFile(reportFile, pdfBuffer);
      await pool.execute(
        'INSERT INTO reports (assessment_id, generated_by, file_path) VALUES (?, ?, ?)',
        [assessmentId, req.user.id, reportFile]
      );
    } catch (reportLogErr) {
      console.warn('[PDF report] could not persist report log:', reportLogErr.message);
    }

    await logAudit({
      req,
      action: 'PDF report exported',
      entityType: 'assessment',
      entityId: assessmentId,
      entityLabel: assessment.name,
      details: `Exported ${findings.length} confirmed finding(s) (${pdfBuffer.length} bytes)`,
    });

    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader(
      'Content-Disposition',
      `attachment; filename="vulneralens-report-${assessmentId}.pdf"`
    );
    res.setHeader('Content-Length', pdfBuffer.length);

    return res.end(pdfBuffer);
  } catch (err) {
    console.error('[PDF report generation]', err);
    if (!res.headersSent) {
      return res.status(500).json({
        error: 'Failed to generate PDF report',
        details: err.message,
      });
    }
    return res.end();
  }
});

export default router;