import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import fs from 'node:fs/promises';
import path from 'node:path';
import pool from '../config/db.js';
import { checkTargetScope } from '../utils/validators.js';
import { getZapTargetUrl } from './zap.js';

const execFileAsync = promisify(execFile);
const EVIDENCE_DIR = path.resolve(process.cwd(), 'evidence', 'nikto');

const activeNiktoJobs = new Map();

function getNiktoDockerConfig() {
  return {
    image: process.env.NIKTO_DOCKER_IMAGE || 'vulneralens-nikto:local',
    network: process.env.DOCKER_SCAN_NETWORK || 'vulneralens_default',
  };
}

async function resolveRunner(scopeUrl) {
  const localBin = process.env.NIKTO_BIN || 'nikto';
  try {
    const { stdout = '' } = await execFileAsync(localBin, ['-Version'], { timeout: 5000 });
    return {
      mode: 'local',
      bin: localBin,
      args: ['-host', scopeUrl, '-nointeractive', '-maxtime', '120s'],
      version: String(stdout).trim().slice(0, 100),
      displayCmd: `nikto -host ${scopeUrl} -nointeractive -maxtime 120s`,
    };
  } catch (err) {
    if (err.code !== 'ENOENT') {
      // Binary exists but -Version returned non-zero; still try local runner.
      return {
        mode: 'local',
        bin: localBin,
        args: ['-host', scopeUrl, '-nointeractive', '-maxtime', '120s'],
        version: '',
        displayCmd: `nikto -host ${scopeUrl} -nointeractive -maxtime 120s`,
      };
    }
  }

  const { image, network } = getNiktoDockerConfig();
  const dockerTarget = getZapTargetUrl(scopeUrl);
  const versionRes = await execFileAsync(
    'docker',
    ['run', '--rm', image, '-Version'],
    { timeout: 15000 }
  ).catch((dockerErr) => {
    if (dockerErr.code === 'ENOENT') {
      throw new Error('Neither local nikto nor docker CLI is available to run Nikto.');
    }
    throw new Error(
      `Nikto Docker runner (${image}) is unavailable. Build it with: docker compose --profile tools build nikto (${dockerErr.message})`
    );
  });

  const containerName = `vulneralens-nikto-${Date.now()}`;
  const args = [
    'run',
    '--rm',
    '--name',
    containerName,
    '--network',
    network,
    image,
    '-host',
    dockerTarget,
    '-nointeractive',
    '-maxtime',
    '120s',
  ];

  return {
    mode: 'docker',
    bin: 'docker',
    containerName,
    args,
    version: String(versionRes.stdout || '').trim().slice(0, 100),
    displayCmd: `docker run --rm --network ${network} ${image} -host ${dockerTarget} -nointeractive -maxtime 120s`,
  };
}

function runCommandWithProgress(scanId, runId, runner, scalePct) {
  return new Promise((resolve, reject) => {
    const child = spawn(runner.bin, runner.args, { windowsHide: true });
    let stdout = '';
    let stderr = '';
    let settled = false;
    let progress = 15;

    activeNiktoJobs.set(scanId, {
      child,
      mode: runner.mode,
      containerName: runner.containerName,
      cancelled: false,
    });

    child.stdout.on('data', (chunk) => {
      if (stdout.length < 4 * 1024 * 1024) stdout += chunk.toString('utf8');
    });
    child.stderr.on('data', (chunk) => {
      if (stderr.length < 2 * 1024 * 1024) stderr += chunk.toString('utf8');
    });

    const heartbeat = setInterval(() => {
      progress = Math.min(85, progress + 7);
      pool.execute('UPDATE tool_runs SET progress_pct=? WHERE id=?', [progress, runId]).catch(() => {});
      pool.execute('UPDATE scans SET progress_pct=? WHERE id=?', [scalePct(progress), scanId]).catch(() => {});
    }, 5000);

    const timeout = setTimeout(() => {
      if (settled) return;
      const job = activeNiktoJobs.get(scanId);
      if (job?.mode === 'docker' && job.containerName) {
        execFile('docker', ['rm', '-f', job.containerName], () => {});
      }
      child.kill('SIGTERM');
    }, 180000);

    child.on('error', (err) => {
      if (settled) return;
      settled = true;
      clearInterval(heartbeat);
      clearTimeout(timeout);
      reject(err);
    });

    child.on('close', (code) => {
      if (settled) return;
      settled = true;
      clearInterval(heartbeat);
      clearTimeout(timeout);
      const job = activeNiktoJobs.get(scanId);
      if (job?.cancelled) {
        return reject(new Error('Scan cancelled by user'));
      }
      resolve({ code: code ?? 0, stdout, stderr });
    });
  });
}

export async function cancelNiktoScan(scanId) {
  const job = activeNiktoJobs.get(scanId);
  if (!job) return false;
  job.cancelled = true;
  if (job.mode === 'docker' && job.containerName) {
    await execFileAsync('docker', ['rm', '-f', job.containerName], { timeout: 8000 }).catch(() => {});
  }
  try {
    job.child.kill('SIGTERM');
  } catch {
    // ignore
  }
  return true;
}

export async function runNiktoScan(
  scanId,
  targetUrl,
  { manageScanLifecycle = true, progressOffset = 0, progressScale = 100 } = {}
) {
  const scalePct = (pct) => Math.max(0, Math.min(100, Math.round(progressOffset + (pct * progressScale) / 100)));
  const scope = checkTargetScope(targetUrl);
  if (!scope.ok) throw new Error(scope.error);

  const started = Date.now();
  let runId = null;

  try {
    if (manageScanLifecycle) {
      await pool.execute(
        `UPDATE scans
         SET status='running', started_at=NOW(), progress_pct=?
         WHERE id=?`,
        [scalePct(5), scanId]
      );
    } else {
      await pool.execute(`UPDATE scans SET progress_pct=? WHERE id=?`, [scalePct(5), scanId]);
    }

    const [insert] = await pool.execute(
      `INSERT INTO tool_runs
       (scan_id, tool_name, command_config, status, started_at)
       VALUES (?, 'Nikto', ?, 'running', NOW())`,
      [scanId, `nikto -host ${scope.url} -nointeractive -maxtime 120s`]
    );

    runId = insert.insertId;

    const runner = await resolveRunner(scope.url);

    await pool.execute(
      `UPDATE tool_runs
       SET tool_version=?, command_config=?, progress_pct=15, stdout_text=?
       WHERE id=?`,
      [
        runner.version || null,
        runner.displayCmd,
        `Nikto ${runner.version || ''} ready (${runner.mode} runner). Starting web-server checks against ${scope.url}.`.trim(),
        runId,
      ]
    );
    await pool.execute(`UPDATE scans SET progress_pct=? WHERE id=?`, [scalePct(15), scanId]);

    const { code, stdout, stderr } = await runCommandWithProgress(scanId, runId, runner, scalePct);

    if (code !== 0 && !stdout.includes('Target IP:')) {
      throw new Error(stderr.trim() || `Nikto exited with code ${code}`);
    }

    await fs.mkdir(EVIDENCE_DIR, { recursive: true });
    const evidencePath = path.join(EVIDENCE_DIR, `scan-${scanId}.txt`);
    await fs.writeFile(evidencePath, `${stdout}\n${stderr}`, 'utf8');

    const findings = parseNiktoOutput(stdout, scope.url);

    for (const item of findings) {
      await pool.execute(
        `INSERT INTO findings
         (scan_id, title, description, severity, category,
          affected_url, http_method, evidence, remediation, source_tool)
         VALUES (?, ?, ?, ?, 'server_misconfiguration', ?, ?, ?, ?, 'Nikto')`,
        [
          scanId,
          item.title.slice(0, 200),
          item.description,
          item.severity,
          item.affectedUrl,
          item.method,
          item.raw,
          'Review the server configuration and remove or restrict the exposed resource.',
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
           exit_code=?,
           parsed_results=?
       WHERE id=?`,
      [
        Date.now() - started,
        stdout,
        stderr,
        code,
        JSON.stringify(findings),
        runId,
      ]
    );

    if (manageScanLifecycle) {
      await pool.execute(
        `UPDATE scans
         SET status='completed',
             evidence_path=?,
             completed_at=NOW(),
             duration_ms=?,
             stdout_text=?,
             stderr_text=?,
             exit_code=?,
             progress_pct=100
         WHERE id=?`,
        [
          evidencePath,
          Date.now() - started,
          stdout,
          stderr,
          code,
          scanId,
        ]
      );
    } else {
      await pool.execute(
        `UPDATE scans SET evidence_path=COALESCE(evidence_path, ?), progress_pct=? WHERE id=?`,
        [evidencePath, scalePct(100), scanId]
      );
    }

    return { findings, evidencePath };
  } catch (err) {
    const message = String(err?.message || err || 'Nikto scan failed');
    const cancelled = message === 'Scan cancelled by user';

    if (runId !== null) {
      await pool.execute(
        `UPDATE tool_runs
         SET status=?,
             completed_at=NOW(),
             duration_ms=?,
             stderr_text=?,
             error_message=?
         WHERE id=? AND status IN ('running', 'pending')`,
        [cancelled ? 'cancelled' : 'failed', Date.now() - started, message, message, runId]
      );
    }

    if (manageScanLifecycle) {
      await pool.execute(
        `UPDATE scans
         SET status='failed',
             error_message=?,
             completed_at=NOW(),
             duration_ms=?,
             stderr_text=?
         WHERE id=? AND status IN ('queued', 'running')`,
        [message, Date.now() - started, message, scanId]
      );
    }

    throw err;
  } finally {
    activeNiktoJobs.delete(scanId);
  }
}

export function parseNiktoOutput(output, baseUrl) {
  return String(output || '')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.startsWith('+ '))
    .filter(
      (line) =>
        !/^\+\s*(Target IP:|Target Hostname:|Target Port:|Start Time:|End Time:|Server:|Platform:|No CGI Directories found)/i.test(line)
    )
    .filter(
      (line) =>
        !/^\+\s*(\d+ host\(s\) tested|\d+ requests?:|Scan terminated:|ERROR:)/i.test(line)
    )
    .map((line) => {
      const description = line.replace(/^\+\s*/, '').trim();
      const withoutCode = description.replace(/^\[\d+\]\s*/, '');

      let severity = 'info';
      if (/SQL injection|remote code execution|command execution/i.test(withoutCode)) {
        severity = 'high';
      } else if (
        /directory indexing|directory listing|configuration information|backup file|sensitive file|default credential|phpinfo/i.test(withoutCode)
      ) {
        severity = 'medium';
      } else if (
        /outdated|deprecated|information disclosure|missing:|is not set|cookie.*without|x-frame-options|x-content-type-options/i.test(withoutCode)
      ) {
        severity = 'low';
      }

      const methodPathMatch = withoutCode.match(/^(GET|POST|HEAD|OPTIONS|PUT|DELETE)\s+(\/[^\s:]*)/i);
      const plainPathMatch = !methodPathMatch ? withoutCode.match(/^(\/[^\s:]*):/) : null;
      const method = methodPathMatch ? methodPathMatch[1].toUpperCase() : null;
      const relPath = methodPathMatch?.[2] || plainPathMatch?.[1] || '';

      let affectedUrl = baseUrl;
      if (relPath) {
        try {
          affectedUrl = new URL(relPath, baseUrl).toString();
        } catch {
          affectedUrl = baseUrl;
        }
      }

      return {
        title: withoutCode.slice(0, 200),
        description,
        severity,
        method,
        affectedUrl,
        raw: line,
      };
    });
}
