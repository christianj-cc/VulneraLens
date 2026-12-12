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
      const doc = new PDFDocument({ margin: 48 });
      const chunks = [];

      doc.on('data', (chunk) => chunks.push(chunk));
      doc.on('error', reject);
      doc.on('end', () => resolve(Buffer.concat(chunks)));

      const sectionTitle = (title) => {
        doc.moveDown(0.8);
        doc.fontSize(14).fillColor('#6B263D').text(title);
        doc.fillColor('#000000');
        doc.moveDown(0.25);
      };

      doc.fontSize(20).fillColor('#332D30').text('VulneraLens Security Assessment Report');
      doc.fillColor('#000000');
      doc.fontSize(9).text('Authorized Web Application Security Assessment · Confirmed Findings Only');

      doc.moveDown();
      doc.fontSize(11).text(`Assessment: ${safeText(assessment.name)}`);
      doc.fontSize(10).text(`Assessment ID: ${assessmentId} | Status: ${safeText(assessment.status)}`);
      doc.text(`Created: ${safeText(assessment.created_at)} | Generated: ${new Date().toLocaleString()}`);
      if (assessment.description) {
        doc.moveDown(0.3);
        doc.text(`Description: ${safeText(assessment.description)}`);
      }

      sectionTitle('Authorized Target Scope');
      if (!targets.length) {
        doc.fontSize(10).text('No linked target records.');
      } else {
        for (const t of targets) {
          doc.fontSize(10).text(
            `- ${safeText(t.target_url)} (Type: ${safeText(t.target_type)}, Authorized: ${t.authorized ? 'Yes' : 'No'})`
          );
        }
      }

      sectionTitle('Executive Summary (Confirmed Findings)');
      doc.fontSize(10).text(
        `Confirmed findings included in report: ${findings.length} of ${totalAllFindings} total active findings (Pending: ${statusTotals.open} | Rejected: ${statusTotals.false_positive} | Mitigated: ${statusTotals.mitigated}).`
      );
      doc.text(
        `Severity breakdown — Critical: ${confirmedBySev.critical} | High: ${confirmedBySev.high} | Medium: ${confirmedBySev.medium} | Low: ${confirmedBySev.low} | Info: ${confirmedBySev.info}`
      );

      sectionTitle('Assessment Methodology & Framework References');
      doc.fontSize(9).text(
        'This assessment followed an authorized, non-destructive lab testing workflow:'
      );
      doc.text(
        '1. Scope Definition: Testing strictly limited to the authorized DVWA target boundary (ALLOWED_TARGET_HOSTS).'
      );
      doc.text(
        '2. Reconnaissance & Discovery: DNS address resolution and Nmap service/port enumeration.'
      );
      doc.text(
        '3. Automated Web & Server Scanning: Authenticated OWASP ZAP spider + active scan and Nikto server checks.'
      );
      doc.text(
        '4. AI-Assisted Triage: Sensitive credentials/cookies redacted prior to advisory AI explanation and remediation guidance.'
      );
      doc.text(
        '5. Human Verification & Reporting: Every finding requires assessor validation before inclusion in this confirmed-only report.'
      );
      doc.moveDown(0.2);
      doc.text(
        'Framework References: OWASP Top 10 (2021), OWASP Web Security Testing Guide (WSTG v4.2), MITRE CWE, and NIST SP 800-115.'
      );

      sectionTitle('Scan Summary');
      doc.fontSize(10).text(`Total active scan runs: ${scans.length}`);
      if (!scans.length) {
        doc.text('No scans recorded.');
      }
      for (const scan of scans) {
        doc.moveDown(0.25);
        doc.fontSize(10).text(`${safeText(scan.scanner_type)} — ${safeText(scan.status)}`);
        doc.fontSize(9).text(
          `Started: ${safeText(scan.started_at)} | Completed: ${safeText(scan.completed_at)} | Duration: ${scan.duration_ms ?? 'N/A'} ms`
        );
        if (scan.error_message) {
          doc.text(`Error: ${safeText(scan.error_message, 1000)}`);
        }
      }

      sectionTitle('Tool Execution Details');
      if (!toolRuns.length) {
        doc.fontSize(10).text('No individual tool execution records found.');
      }
      for (const tool of toolRuns) {
        doc.fontSize(10).text(
          `${safeText(tool.tool_name)}${tool.tool_version ? ` (${safeText(tool.tool_version, 100)})` : ''} — ${safeText(tool.status)}`
        );
        doc.fontSize(9).text(
          `Started: ${safeText(tool.started_at)} | Completed: ${safeText(tool.completed_at)} | Duration: ${tool.duration_ms ?? 'N/A'} ms`
        );
        if (tool.command_config) {
          doc.text(`Configuration: ${safeText(tool.command_config, 1000)}`);
        }
        if (tool.error_message) {
          doc.text(`Error: ${safeText(tool.error_message, 1000)}`);
        }
        doc.moveDown(0.25);
      }

      sectionTitle('Confirmed Findings');
      if (!findings.length) {
        doc.fontSize(10).text('No confirmed findings were recorded for this assessment.');
      }

      findings.forEach((finding, index) => {
        doc.moveDown(0.7);
        doc.fontSize(12).fillColor('#332D30').text(
          `${index + 1}. [${String(finding.severity).toUpperCase()}] ${safeText(finding.title, 200)}`
        );
        doc.fillColor('#000000');

        doc.fontSize(9).text(
          `Category: ${safeText(finding.category)} | Source Tool: ${safeText(finding.source_tool)} | Method: ${safeText(finding.http_method)} | Parameter: ${safeText(finding.affected_parameter)}`
        );
        doc.text(`Affected URL: ${safeText(finding.affected_url, 500)}`);
        if (finding.payload) {
          doc.text(`Captured Payload: ${safeText(finding.payload, 800)}`);
        }

        doc.moveDown(0.2);
        doc.fontSize(10).text('Scanner Description');
        doc.fontSize(9).text(safeText(finding.description));

        if (finding.ai_explanation || finding.ai_root_cause) {
          doc.moveDown(0.2);
          doc.fontSize(10).text(
            `AI Advisory Triage (${safeText(finding.ai_model, 80)}, confidence: ${safeText(finding.ai_confidence, 30)}${finding.ai_classification ? `, ${safeText(finding.ai_classification, 40)}` : ''})`
          );
          if (finding.ai_explanation) doc.fontSize(9).text(safeText(finding.ai_explanation));
          if (finding.ai_root_cause) doc.fontSize(9).text(`Likely Root Cause: ${safeText(finding.ai_root_cause)}`);
          if (finding.ai_affected_location) doc.fontSize(9).text(`Affected Location: ${safeText(finding.ai_affected_location, 1000)}`);
          if (finding.ai_triggered_fields) doc.fontSize(9).text(`Triggered Fields: ${safeText(finding.ai_triggered_fields, 1000)}`);
          if (finding.ai_reproduction_steps) {
            doc.fontSize(9).text(`Reproduction Guidance: ${safeText(finding.ai_reproduction_steps, 2500)}`);
          }
        }

        const reviews = reviewsByFinding.get(finding.id) || [];
        if (reviews.length > 0) {
          doc.moveDown(0.2);
          doc.fontSize(10).text('Assessor Verification');
          for (const r of reviews.slice(0, 3)) {
            doc.fontSize(9).text(
              `- ${safeText(r.assessor_name)} (${safeText(r.decision)}) on ${safeText(r.reviewed_at)}: ${safeText(r.remarks, 800)}`
            );
          }
        }

        if (finding.evidence) {
          doc.moveDown(0.2);
          doc.fontSize(10).text('Scanner Evidence');
          doc.fontSize(8).text(safeText(finding.evidence, 2000));
        }

        if (finding.request_evidence) {
          doc.moveDown(0.2);
          doc.fontSize(10).text('Request Evidence (Redacted)');
          doc.fontSize(8).text(safeText(finding.request_evidence, 2000));
        }

        if (finding.response_evidence) {
          doc.moveDown(0.2);
          doc.fontSize(10).text('Response Evidence (Redacted)');
          doc.fontSize(8).text(safeText(finding.response_evidence, 2000));
        }

        doc.moveDown(0.2);
        doc.fontSize(10).text('Remediation');
        doc.fontSize(9).text(safeText(finding.ai_remediation || finding.remediation));

        if (finding.references_text) {
          doc.moveDown(0.2);
          doc.fontSize(10).text('References');
          doc.fontSize(8).text(safeText(finding.references_text, 1000));
        }
      });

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