import pool from '../config/db.js';
import { checkTargetScope } from '../utils/validators.js';
import { runNmapDnsScan } from './nmapDns.js';
import { runNiktoScan, cancelNiktoScan } from './nikto.js';
import { runZapScan, cancelZapScan } from './zap.js';

const activeAllScans = new Map();

export async function cancelAllScan(scanId) {
  const state = activeAllScans.get(scanId);
  if (!state) return false;
  state.cancelled = true;
  if (state.currentTool === 'nikto') {
    await cancelNiktoScan(scanId).catch(() => {});
  } else if (state.currentTool === 'zap') {
    await cancelZapScan(scanId).catch(() => {});
  }
  return true;
}

/**
 * Run DNS + Nmap, Nikto, and OWASP ZAP sequentially under one scan record
 * so tools do not overload DVWA or Docker concurrently.
 */
export async function runAllScans(scanId, targetUrl) {
  const scope = checkTargetScope(targetUrl);
  if (!scope.ok) {
    await pool.execute(
      `UPDATE scans SET status = 'failed', error_message = ?, completed_at = NOW() WHERE id = ?`,
      [scope.error, scanId]
    );
    throw new Error(scope.error);
  }

  const started = Date.now();
  const state = { cancelled: false, currentTool: null };
  activeAllScans.set(scanId, state);

  const stages = [
    {
      key: 'nmap_dns',
      label: 'Nmap + DNS',
      offset: 0,
      scale: 20,
      run: () => runNmapDnsScan(scanId, scope.url, { manageScanLifecycle: false, progressOffset: 0, progressScale: 20 }),
    },
    {
      key: 'nikto',
      label: 'Nikto',
      offset: 20,
      scale: 25,
      run: () => runNiktoScan(scanId, scope.url, { manageScanLifecycle: false, progressOffset: 20, progressScale: 25 }),
    },
    {
      key: 'zap',
      label: 'OWASP ZAP',
      offset: 45,
      scale: 55,
      run: () => runZapScan(scanId, scope.url, { manageScanLifecycle: false, progressOffset: 45, progressScale: 55 }),
    },
  ];

  const summaries = [];
  const failures = [];

  try {
    await pool.execute(
      `UPDATE scans SET status = 'running', started_at = NOW(), progress_pct = 2 WHERE id = ?`,
      [scanId]
    );

    for (const stage of stages) {
      if (state.cancelled) {
        throw new Error('Scan cancelled by user');
      }
      state.currentTool = stage.key;

      try {
        await stage.run();
        summaries.push(`${stage.label}: completed`);
      } catch (err) {
        const msg = String(err?.message || err || 'Failed');
        if (state.cancelled || msg === 'Scan cancelled by user') {
          throw new Error('Scan cancelled by user');
        }
        failures.push(`${stage.label}: ${msg}`);
        summaries.push(`${stage.label}: failed (${msg})`);
      }
    }

    const duration = Date.now() - started;
    if (failures.length > 0) {
      const errorMsg = failures.join(' | ').slice(0, 3000);
      await pool.execute(
        `UPDATE scans
         SET status = 'failed',
             completed_at = NOW(),
             duration_ms = ?,
             progress_pct = 100,
             stdout_text = ?,
             error_message = ?,
             stderr_text = ?
         WHERE id = ? AND status IN ('queued', 'running')`,
        [duration, summaries.join('\n'), errorMsg, errorMsg, scanId]
      );
      return { completed: false, summaries, failures };
    }

    await pool.execute(
      `UPDATE scans
       SET status = 'completed',
           completed_at = NOW(),
           duration_ms = ?,
           progress_pct = 100,
           stdout_text = ?,
           exit_code = 0
       WHERE id = ? AND status IN ('queued', 'running')`,
      [duration, summaries.join('\n'), scanId]
    );

    return { completed: true, summaries };
  } catch (err) {
    const msg = String(err?.message || err || 'All-tools scan failed');
    await pool.execute(
      `UPDATE scans
       SET status = 'failed',
           completed_at = NOW(),
           duration_ms = ?,
           stdout_text = COALESCE(?, stdout_text),
           error_message = ?,
           stderr_text = ?
       WHERE id = ? AND status IN ('queued', 'running')`,
      [Date.now() - started, summaries.join('\n') || null, msg, msg, scanId]
    );
    throw err;
  } finally {
    activeAllScans.delete(scanId);
  }
}
