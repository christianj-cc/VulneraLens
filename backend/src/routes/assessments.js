import { Router } from 'express';
import PDFDocument from 'pdfkit';
import pool from '../config/db.js';
import { authenticate, authorize } from '../middleware/auth.js';
import { isPositiveInt } from '../utils/validators.js';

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
       GROUP BY f.severity`,
      [assessmentId]
    );

    const [catRows] = await pool.execute(
      `SELECT f.category, COUNT(*) AS count
       FROM findings f
       JOIN scans s ON f.scan_id = s.id
       WHERE s.assessment_id = ?
       GROUP BY f.category
       ORDER BY count DESC`,
      [assessmentId]
    );

    const [statusRows] = await pool.execute(
      `SELECT f.status, COUNT(*) AS count
       FROM findings f
       JOIN scans s ON f.scan_id = s.id
       WHERE s.assessment_id = ?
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
      // Tool execution logs are supplemental; a missing legacy table must not
      // prevent exporting the confirmed findings report.
      console.warn('[PDF report] tool_runs unavailable:', toolLogError.message);
    }

    // Build the PDF in memory before sending the response.
    const pdfBuffer = await new Promise((resolve, reject) => {
      const doc = new PDFDocument({ margin: 48 });
      const chunks = [];

      doc.on('data', (chunk) => chunks.push(chunk));
      doc.on('error', reject);
      doc.on('end', () => resolve(Buffer.concat(chunks)));

      doc.fontSize(20)
        .text('VulneraLens Security Assessment Report');

      doc.moveDown();
      doc.fontSize(12).text(`Assessment: ${safeText(assessment.name)}`);
      doc.text(`Assessment ID: ${assessmentId}`);
      doc.text(`Status: ${safeText(assessment.status)}`);
      doc.text(`Created: ${safeText(assessment.created_at)}`);
      doc.text(`Generated: ${new Date().toLocaleString()}`);

      if (assessment.description) {
        doc.moveDown(0.5);
        doc.fontSize(10).text(`Description: ${safeText(assessment.description)}`);
      }

      doc.moveDown();
      doc.fontSize(14).text('Scan Summary');
      doc.moveDown(0.3);

      doc.fontSize(10).text(`Total scan runs: ${scans.length}`);

      if (!scans.length) {
        doc.text('No scans recorded.');
      }

      for (const scan of scans) {
        doc.moveDown(0.3);
        doc.fontSize(10).text(
          `${scan.scanner_type} — ${scan.status}`
        );
        doc.fontSize(9).text(
          `Started: ${safeText(scan.started_at)} | Completed: ${safeText(scan.completed_at)} | Duration: ${scan.duration_ms ?? 'N/A'} ms`
        );

        if (scan.error_message) {
          doc.text(`Error: ${safeText(scan.error_message, 1000)}`);
        }
      }

      doc.moveDown();
      doc.fontSize(14).text('Individual Tool Execution');
      doc.moveDown(0.3);

      if (!toolRuns.length) {
        doc.fontSize(10).text('No individual tool execution records found.');
      }

      for (const tool of toolRuns) {
        doc.fontSize(10).text(
          `${tool.tool_name}${tool.tool_version ? ` (${tool.tool_version})` : ''} — ${tool.status}`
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

        doc.moveDown(0.3);
      }

      doc.moveDown();
      doc.fontSize(14).text('Confirmed Findings');
      doc.moveDown(0.3);
      doc.fontSize(10).text(`Confirmed finding count: ${findings.length}`);

      if (!findings.length) {
        doc.moveDown(0.5);
        doc.text('No confirmed findings were recorded for this assessment.');
      }

      findings.forEach((finding, index) => {
        doc.moveDown();
        doc.fontSize(12).text(
          `${index + 1}. [${String(finding.severity).toUpperCase()}] ${safeText(finding.title, 200)}`
        );

        doc.fontSize(9).text(`Category: ${safeText(finding.category)}`);
        doc.text(`URL: ${safeText(finding.affected_url, 500)}`);
        doc.text(`Source: ${safeText(finding.source_tool)}`);
        doc.text(`HTTP Method: ${safeText(finding.http_method)}`);
        doc.text(`Affected Parameter: ${safeText(finding.affected_parameter)}`);

        doc.moveDown(0.2);
        doc.fontSize(10).text('Description');
        doc.fontSize(9).text(safeText(finding.ai_explanation || finding.description));

        if (finding.ai_root_cause) {
          doc.moveDown(0.2);
          doc.fontSize(10).text('Likely Root Cause');
          doc.fontSize(9).text(safeText(finding.ai_root_cause));
        }
        if (finding.ai_affected_location) {
          doc.moveDown(0.2);
          doc.fontSize(10).text('Affected Location');
          doc.fontSize(9).text(safeText(finding.ai_affected_location, 1500));
        }
        if (finding.ai_triggered_fields) {
          doc.moveDown(0.2);
          doc.fontSize(10).text('Triggered Fields');
          doc.fontSize(9).text(safeText(finding.ai_triggered_fields, 1500));
        }
        if (finding.ai_reproduction_steps) {
          doc.moveDown(0.2);
          doc.fontSize(10).text('Reproduction Guidance');
          doc.fontSize(9).text(safeText(finding.ai_reproduction_steps, 2500));
        }

        if (finding.evidence) {
          doc.moveDown(0.2);
          doc.fontSize(10).text('Evidence');
          doc.fontSize(8).text(safeText(finding.evidence, 2500));
        }

        if (finding.request_evidence) {
          doc.moveDown(0.2);
          doc.fontSize(10).text('Request Evidence');
          doc.fontSize(8).text(safeText(finding.request_evidence, 2500));
        }

        if (finding.response_evidence) {
          doc.moveDown(0.2);
          doc.fontSize(10).text('Response Evidence');
          doc.fontSize(8).text(safeText(finding.response_evidence, 2500));
        }

        doc.moveDown(0.2);
        doc.fontSize(10).text('Remediation');
        doc.fontSize(9).text(
          safeText(finding.ai_remediation || finding.remediation)
        );

        if (finding.references_text) {
          doc.moveDown(0.2);
          doc.fontSize(10).text('References');
          doc.fontSize(8).text(safeText(finding.references_text, 1000));
        }
      });

      doc.end();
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