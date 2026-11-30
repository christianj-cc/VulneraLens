import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import fs from 'node:fs/promises';
import path from 'node:path';
import pool from '../config/db.js';
import { checkTargetScope } from '../utils/validators.js';

const execFileAsync = promisify(execFile);
const EVIDENCE_DIR = path.resolve(process.cwd(), 'evidence', 'nikto');

export async function runNiktoScan(scanId, targetUrl) {
  const scope = checkTargetScope(targetUrl);
  if (!scope.ok) throw new Error(scope.error);

  const started = Date.now();
  const config = ['-host', scope.url, '-nointeractive'];
  let runId = null;

  try {
    await pool.execute(
      `UPDATE scans
       SET status='running', started_at=NOW(), progress_pct=5
       WHERE id=?`,
      [scanId]
    );

    const [insert] = await pool.execute(
      `INSERT INTO tool_runs
       (scan_id, tool_name, command_config, status, started_at)
       VALUES (?, 'Nikto', ?, 'running', NOW())`,
      [scanId, `nikto ${config.join(' ')}`]
    );

    runId = insert.insertId;

    const versionInfo = await execFileAsync(
      'nikto',
      ['-Version'],
      { timeout: 10000 }
    ).catch(() => ({ stdout: '' }));

    await pool.execute(
      `UPDATE tool_runs
       SET tool_version=?, progress_pct=10, stdout_text=?
       WHERE id=?`,
      [
        String(versionInfo.stdout || '').slice(0, 100),
        'Nikto version check completed. Starting web-server checks against the authorized DVWA URL.',
        runId
      ]
    );

    await pool.execute(
      `UPDATE scans SET progress_pct=10 WHERE id=?`,
      [scanId]
    );

    const { stdout = '', stderr = '' } = await execFileAsync(
      'nikto',
      config,
      { timeout: 180000, maxBuffer: 8 * 1024 * 1024 }
    );

    await fs.mkdir(EVIDENCE_DIR, { recursive: true });

    const evidencePath = path.join(
      EVIDENCE_DIR,
      `scan-${scanId}.txt`
    );

    await fs.writeFile(
      evidencePath,
      `${stdout}\n${stderr}`,
      'utf8'
    );

    const findings = parseNiktoOutput(stdout);

    for (const item of findings) {
      await pool.execute(
        `INSERT INTO findings
         (scan_id, title, description, severity, category,
          affected_url, evidence, remediation, source_tool)
         VALUES (?, ?, ?, ?, 'server_misconfiguration', ?, ?, ?, 'Nikto')`,
        [
          scanId,
          item.title.slice(0, 200),
          item.description,
          item.severity,
          scope.url,
          item.raw,
          'Review the server configuration and remove or restrict the exposed resource.'
        ]
      );
    }

    await pool.execute(
      `UPDATE tool_runs
       SET status='completed',
           completed_at=NOW(),
           duration_ms=?,
           progress_pct=100,
           stdout_text=?,
           stderr_text=?,
           exit_code=0,
           parsed_results=?
       WHERE id=?`,
      [
        Date.now() - started,
        stdout,
        stderr,
        JSON.stringify(findings),
        runId
      ]
    );

    await pool.execute(
      `UPDATE scans
       SET status='completed',
           evidence_path=?,
           completed_at=NOW(),
           duration_ms=?,
           stdout_text=?,
           stderr_text=?,
           exit_code=0,
           progress_pct=100
       WHERE id=?`,
      [
        evidencePath,
        Date.now() - started,
        stdout,
        stderr,
        scanId
      ]
    );

    return { findings, evidencePath };

  } catch (err) {
    const message = err.code === 'ENOENT'
      ? 'Nikto executable not found in backend container.'
      : String(err?.message || err || 'Nikto scan failed');

    if (runId !== null) {
      await pool.execute(
        `UPDATE tool_runs
         SET status='failed',
             completed_at=NOW(),
             duration_ms=?,
             stderr_text=?,
             error_message=?
         WHERE id=? AND status IN ('running', 'pending')`,
        [Date.now() - started, message, message, runId]
      );
    }

    await pool.execute(
      `UPDATE scans
       SET status='failed',
           error_message=?,
           completed_at=NOW(),
           duration_ms=?,
           stderr_text=?
       WHERE id=?`,
      [message, Date.now() - started, message, scanId]
    );

    throw err;
  }
}

function parseNiktoOutput(output) {
  return String(output || '')
    .split(/\r?\n/)
    .map(line => line.trim())
    .filter(line => line.startsWith('+ '))
    .filter(line =>
      !/^\+\s*(Target IP|Target Hostname|Target Port|Start Time|End Time|Server:)/i.test(line)
    )
    .filter(line =>
      !/^\+\s*(\d+ requests:|\d+ host\(s\) tested)/i.test(line)
    )
    .map(line => {
      const description = line.replace(/^\+\s*/, '').trim();

      let severity = 'info';

      if (/SQL injection|remote code execution|command execution/i.test(description)) {
        severity = 'high';
      } else if (
        /directory indexing|directory listing|configuration information may be available remotely|backup file|sensitive file|default credential/i.test(description)
      ) {
        severity = 'medium';
      } else if (
        /outdated|deprecated|information disclosure|missing:|is not set/i.test(description)
      ) {
        severity = 'low';
      }

      return {
        title: description.slice(0, 200),
        description,
        severity,
        raw: line
      };
    });
}
