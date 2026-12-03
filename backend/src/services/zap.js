import fs from 'node:fs/promises';
import path from 'node:path';
import pool from '../config/db.js';
import { checkTargetScope } from '../utils/validators.js';
import { sanitize } from './ai.js';

const EVIDENCE_DIR = path.resolve(process.cwd(), 'evidence', 'zap');
const SCAN_POLICY_NAME = 'VulneraLens-DVWA';

// Active scan rules disabled for local Docker DVWA stability and signal quality:
// - 40026: DOM XSS (launches headless Firefox/Selenium inside ZAP and hangs)
// - 10104: User Agent Fuzzer (generates hundreds of repetitive informational alerts)
// - 40020/40021/40022/40027: non-MySQL time-based SQLi rules (DVWA uses MySQL/MariaDB)
const DISABLED_SCANNER_IDS = '40026,10104,40020,40021,40022,40027';

// Track active ZAP jobs per backend scanId so cancellation and cleanup can stop ZAP jobs.
const activeZapJobs = new Map();

function getZapConfig() {
  return {
    baseUrl: (process.env.ZAP_API_URL || 'http://127.0.0.1:8090').replace(/\/+$/, ''),
    apiKey: process.env.ZAP_API_KEY || '',
    dvwaUser: process.env.DVWA_USER || 'admin',
    dvwaPassword: process.env.DVWA_PASSWORD || 'password',
    dvwaSecurity: process.env.DVWA_SECURITY || 'low',
  };
}

/**
 * Convert the Windows DVWA address into the address
 * accessible from the ZAP Docker container.
 */
export function getZapTargetUrl(targetUrl) {
  const target = new URL(targetUrl);

  const isLocalDvwa =
    ['localhost', '127.0.0.1'].includes(target.hostname) &&
    target.port === '8080';

  if (!isLocalDvwa) {
    return target.toString();
  }

  const zapBase = new URL(
    process.env.ZAP_DVWA_TARGET_URL || 'http://dvwa'
  );

  const mappedUrl = new URL(zapBase.origin);
  mappedUrl.pathname = target.pathname;
  mappedUrl.search = target.search;

  return mappedUrl.toString();
}

/**
 * Convert ZAP's internal DVWA URLs back into the
 * original assessment target URLs for the UI/database.
 */
export function mapAlertUrlToAssessmentUrl(
  alertUrl,
  zapTargetUrl,
  assessmentTargetUrl
) {
  try {
    const alert = new URL(alertUrl);
    const zapBase = new URL(zapTargetUrl);

    if (alert.origin !== zapBase.origin) {
      return alertUrl;
    }

    const originalBase = new URL(assessmentTargetUrl);

    return new URL(
      `${alert.pathname}${alert.search}${alert.hash}`,
      originalBase
    ).toString();
  } catch {
    return alertUrl || assessmentTargetUrl;
  }
}

async function zapRequest(endpoint, params = {}, timeoutMs = 30000) {
  const { baseUrl, apiKey } = getZapConfig();
  const url = new URL(`${baseUrl}${endpoint}`);

  if (apiKey) url.searchParams.set('apikey', apiKey);

  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null) {
      url.searchParams.set(k, String(v));
    }
  }

  try {
    const res = await fetch(url, {
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (!res.ok) {
      const detail = await res.text().catch(() => '');
      throw new Error(`ZAP API error ${res.status} on ${endpoint}${detail ? `: ${detail.slice(0, 160)}` : ''}`);
    }

    return await res.json();
  } catch (err) {
    if (err.name === 'TimeoutError' || err.name === 'AbortError') {
      throw new Error(`ZAP API request timed out after ${Math.round(timeoutMs / 1000)}s on ${endpoint}`);
    }

    throw err;
  }
}

async function zapRequestWithRetry(endpoint, params = {}, timeoutMs = 30000, attempts = 3) {
  let lastErr;
  for (let i = 0; i < attempts; i++) {
    try {
      return await zapRequest(endpoint, params, timeoutMs);
    } catch (err) {
      lastErr = err;
      const isClientError = /ZAP API error 4\d\d/.test(err.message);
      if (isClientError || i === attempts - 1) throw err;
      await new Promise((r) => setTimeout(r, 2000 * (i + 1)));
    }
  }
  throw lastErr;
}

/**
 * Stop any leftover ZAP spider or active scan jobs so scans do not stack.
 */
async function stopLeftoverZapScans() {
  await zapRequest('/JSON/spider/action/stopAllScans/', {}, 10000).catch(() => {});
  await zapRequest('/JSON/ascan/action/stopAllScans/', {}, 10000).catch(() => {});
}

/**
 * Initialize DVWA's internal database if /login.php redirects to /setup.php.
 */
async function ensureDvwaSetup(targetBaseUrl) {
  const setupUrl = new URL('/setup.php', targetBaseUrl).toString();
  const s1 = await fetch(setupUrl, { redirect: 'manual', signal: AbortSignal.timeout(10000) });
  const sHtml = await s1.text();
  const sCk = (s1.headers.get('set-cookie') || '').match(/PHPSESSID=([^;]+)/i)?.[1] || '';
  const sTok = sHtml.match(/name=['"]user_token['"][^>]*value=['"]([^'"]+)['"]/i)?.[1] || '';
  const sBody = new URLSearchParams({
    create_db: 'Create / Reset Database',
    ...(sTok ? { user_token: sTok } : {}),
  });
  await fetch(setupUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      ...(sCk ? { Cookie: `PHPSESSID=${sCk}` } : {}),
    },
    body: sBody.toString(),
    redirect: 'manual',
    signal: AbortSignal.timeout(15000),
  });
}

/**
 * Authenticate to DVWA and return the verified session Cookie header value.
 */
async function authenticateDvwa(targetBaseUrl, allowAutoSetup = true) {
  const { dvwaUser, dvwaPassword, dvwaSecurity } = getZapConfig();
  const loginUrl = new URL('/login.php', targetBaseUrl).toString();

  const getRes = await fetch(loginUrl, { redirect: 'manual', signal: AbortSignal.timeout(10000) });
  const html = await getRes.text();
  const setCookie = getRes.headers.get('set-cookie') || '';
  const phpSessMatch = setCookie.match(/PHPSESSID=([^;]+)/i);
  const tokenMatch = html.match(/name=['"]user_token['"][^>]*value=['"]([^'"]+)['"]/i);

  const phpsessid = phpSessMatch ? phpSessMatch[1] : '';
  const body = new URLSearchParams({
    username: dvwaUser,
    password: dvwaPassword,
    Login: 'Login',
  });
  if (tokenMatch) body.set('user_token', tokenMatch[1]);

  const postRes = await fetch(loginUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      ...(phpsessid ? { Cookie: `PHPSESSID=${phpsessid}` } : {}),
    },
    body: body.toString(),
    redirect: 'manual',
    signal: AbortSignal.timeout(10000),
  });

  const location = postRes.headers.get('location') || '';
  if (allowAutoSetup && location.includes('setup.php')) {
    await ensureDvwaSetup(targetBaseUrl);
    return authenticateDvwa(targetBaseUrl, false);
  }

  const postCookie = postRes.headers.get('set-cookie') || '';
  const finalSessMatch = postCookie.match(/PHPSESSID=([^;]+)/i);
  const finalSess = finalSessMatch ? finalSessMatch[1] : phpsessid;

  if (!finalSess || location.includes('login.php') || location.includes('setup.php')) {
    return null;
  }

  return `PHPSESSID=${finalSess}; security=${dvwaSecurity}`;
}

export function mapZapRisk(risk) {
  const r = String(risk || '').toLowerCase();
  if (r.includes('high')) return 'high';
  if (r.includes('medium')) return 'medium';
  if (r.includes('low')) return 'low';
  return 'info';
}

async function configureZapPolicyAndExclusions() {
  // Prevent spider and active scan from hitting logout/setup and terminating the DVWA session.
  for (const regex of ['.*logout\\.php.*', '.*setup\\.php.*']) {
    await zapRequest('/JSON/spider/action/excludeFromScan/', { regex }, 10000).catch(() => {});
    await zapRequest('/JSON/ascan/action/excludeFromScan/', { regex }, 10000).catch(() => {});
  }

  // Keep spider bounded for local DVWA responsiveness.
  await zapRequest('/JSON/spider/action/setOptionMaxDepth/', { Integer: 4 }, 10000).catch(() => {});
  await zapRequest('/JSON/spider/action/setOptionMaxChildren/', { Integer: 15 }, 10000).catch(() => {});
  await zapRequest('/JSON/spider/action/setOptionThreadCount/', { Integer: 2 }, 10000).catch(() => {});

  // Throttle active scanner so ZAP API and DVWA stay responsive on Docker Desktop.
  await zapRequest('/JSON/ascan/action/setOptionThreadPerHost/', { Integer: 2 }, 10000).catch(() => {});
  await zapRequest('/JSON/ascan/action/setOptionDelayInMs/', { Integer: 25 }, 10000).catch(() => {});
  await zapRequest('/JSON/ascan/action/setOptionMaxScanDurationInMins/', { Integer: 8 }, 10000).catch(() => {});

  // Create a clean dedicated scan policy for DVWA.
  await zapRequest('/JSON/ascan/action/removeScanPolicy/', { scanPolicyName: SCAN_POLICY_NAME }, 10000).catch(() => {});
  await zapRequest('/JSON/ascan/action/addScanPolicy/', { scanPolicyName: SCAN_POLICY_NAME }, 15000);
  await zapRequest('/JSON/ascan/action/disableScanners/', {
    ids: DISABLED_SCANNER_IDS,
    scanPolicyName: SCAN_POLICY_NAME,
  }, 15000);

  return SCAN_POLICY_NAME;
}

async function pollZapStatus({
  scanId,
  statusEndpoint,
  stopEndpoint,
  zapJobId,
  timeoutMs = 540000,
  toolRunId = null,
  offset = 0,
  scale = 100,
  mapScanProgress = (pct) => pct,
}) {
  const start = Date.now();
  let consecutivePollErrors = 0;

  while (Date.now() - start < timeoutMs) {
    const jobState = activeZapJobs.get(scanId);
    if (jobState?.cancelled) {
      await zapRequest(stopEndpoint, { scanId: zapJobId }, 10000).catch(() => {});
      throw new Error('Scan cancelled by user');
    }

    try {
      const data = await zapRequest(statusEndpoint, { scanId: zapJobId }, 25000);
      consecutivePollErrors = 0;
      const pct = Number(data.status ?? 0);

      if (toolRunId !== null) {
        const scaled = Math.max(0, Math.min(100, Math.round(offset + (pct * scale) / 100)));
        await pool.execute('UPDATE tool_runs SET progress_pct=? WHERE id=?', [scaled, toolRunId]);
        await pool.execute('UPDATE scans SET progress_pct=? WHERE id=?', [mapScanProgress(scaled), scanId]);
      }

      if (pct >= 100) return;
    } catch (err) {
      consecutivePollErrors += 1;
      console.warn(`[ZAP scan ${scanId}] status poll warning (${consecutivePollErrors}/4):`, err.message);
      if (consecutivePollErrors >= 4) {
        await zapRequest(stopEndpoint, { scanId: zapJobId }, 10000).catch(() => {});
        throw err;
      }
    }

    await new Promise((r) => setTimeout(r, 3000));
  }

  // Final status check in case ZAP just reached 100% right at the timeout boundary.
  try {
    const finalStatus = await zapRequest(statusEndpoint, { scanId: zapJobId }, 15000);
    if (Number(finalStatus.status ?? 0) >= 100) {
      return;
    }
  } catch {
    // Proceed to stop and throw timeout.
  }

  await zapRequest(stopEndpoint, { scanId: zapJobId }, 10000).catch(() => {});
  throw new Error(`ZAP scan timed out after ${Math.round(timeoutMs / 1000)}s on ${statusEndpoint}`);
}

/**
 * Group identical ZAP alert instances (same plugin/alert, risk, method, pathname, param)
 * so repeated query-string variations do not flood the database while preserving sample URLs.
 */
export function deduplicateZapAlerts(alerts, zapTargetUrl, assessmentTargetUrl) {
  const groups = new Map();

  for (const a of alerts) {
    const mappedUrl = mapAlertUrlToAssessmentUrl(a.url, zapTargetUrl, assessmentTargetUrl);
    let pathname = mappedUrl;
    try {
      pathname = new URL(mappedUrl).pathname || '/';
    } catch {
      pathname = String(mappedUrl || '');
    }

    const pluginKey = a.pluginId || a.alertRef || a.alert || a.name || 'zap-alert';
    const key = [
      pluginKey,
      mapZapRisk(a.risk),
      String(a.method || '').toUpperCase(),
      pathname,
      String(a.param || ''),
    ].join('|');

    if (!groups.has(key)) {
      groups.set(key, {
        primary: a,
        mappedUrl,
        occurrences: 1,
        sampleUrls: mappedUrl ? [mappedUrl] : [],
        sampleAttacks: a.attack ? [a.attack] : [],
      });
    } else {
      const entry = groups.get(key);
      entry.occurrences += 1;
      if (mappedUrl && !entry.sampleUrls.includes(mappedUrl) && entry.sampleUrls.length < 10) {
        entry.sampleUrls.push(mappedUrl);
      }
      if (a.attack && !entry.sampleAttacks.includes(a.attack) && entry.sampleAttacks.length < 5) {
        entry.sampleAttacks.push(a.attack);
      }
      // Prefer an instance that carries non-empty attack/evidence/messageId.
      if (!entry.primary.messageId && a.messageId) entry.primary = a;
      if (!entry.primary.attack && a.attack) entry.primary = a;
    }
  }

  return Array.from(groups.values());
}

async function fetchMessageEvidence(messageId) {
  if (!messageId) return { requestText: null, responseText: null };
  try {
    const data = await zapRequest('/JSON/core/view/message/', { id: messageId }, 8000);
    const msg = data?.message;
    if (!msg) return { requestText: null, responseText: null };

    const reqCombined = [msg.requestHeader, msg.requestBody].filter(Boolean).join('\n\n');
    const resCombined = [msg.responseHeader, msg.responseBody].filter(Boolean).join('\n\n');
    return {
      requestText: reqCombined ? sanitize(reqCombined, 4000) : null,
      responseText: resCombined ? sanitize(resCombined, 4000) : null,
    };
  } catch {
    return { requestText: null, responseText: null };
  }
}

export async function cancelZapScan(scanId) {
  const job = activeZapJobs.get(scanId);
  if (!job) return false;
  job.cancelled = true;
  if (job.spiderScanId) {
    await zapRequest('/JSON/spider/action/stop/', { scanId: job.spiderScanId }, 8000).catch(() => {});
  }
  if (job.activeScanId) {
    await zapRequest('/JSON/ascan/action/stop/', { scanId: job.activeScanId }, 8000).catch(() => {});
  }
  return true;
}

/**
 * Run authenticated OWASP ZAP spider + active scan on an in-scope target.
 */
export async function runZapScan(
  scanId,
  targetUrl,
  { manageScanLifecycle = true, progressOffset = 0, progressScale = 100 } = {}
) {
  const scalePct = (pct) => Math.max(0, Math.min(100, Math.round(progressOffset + (pct * progressScale) / 100)));
  const scope = checkTargetScope(targetUrl);
  if (!scope.ok) {
    if (manageScanLifecycle) {
      await pool.execute(
        `UPDATE scans SET status = 'failed', error_message = ?, completed_at = NOW() WHERE id = ?`,
        [scope.error, scanId]
      );
    }
    throw new Error(scope.error);
  }

  const zapTargetUrl = getZapTargetUrl(scope.url);
  const zapStarted = Date.now();
  let zapRunId = null;
  const workflow = [];
  const jobState = { spiderScanId: null, activeScanId: null, cancelled: false };
  activeZapJobs.set(scanId, jobState);

  try {
    if (manageScanLifecycle) {
      await pool.execute(
        `UPDATE scans SET status = 'running', started_at = NOW(), progress_pct = ? WHERE id = ?`,
        [scalePct(2), scanId]
      );
    } else {
      await pool.execute(`UPDATE scans SET progress_pct = ? WHERE id = ?`, [scalePct(2), scanId]);
    }

    const [zapRun] = await pool.execute(
      `INSERT INTO tool_runs
       (scan_id, tool_name, command_config, status, started_at)
       VALUES (?, 'OWASP ZAP', ?, 'running', NOW())`,
      [
        scanId,
        `Target: ${scope.url} (ZAP target: ${zapTargetUrl}); policy: ${SCAN_POLICY_NAME} (threads=2, delay=25ms, disabled=${DISABLED_SCANNER_IDS})`,
      ]
    );

    zapRunId = zapRun.insertId;

    const logStage = async (message, progress) => {
      workflow.push(message);
      await pool.execute(
        'UPDATE tool_runs SET stdout_text=?, progress_pct=? WHERE id=?',
        [workflow.join('\n'), progress, zapRunId]
      );
      await pool.execute(
        'UPDATE scans SET progress_pct=? WHERE id=?',
        [scalePct(progress), scanId]
      );
    };

    await logStage('Connecting to the ZAP API and checking tool version.', 5);
    const versionInfo = await zapRequestWithRetry('/JSON/core/view/version/', {}, 15000, 2);
    if (versionInfo?.version) {
      await pool.execute(
        'UPDATE tool_runs SET tool_version=? WHERE id=?',
        [String(versionInfo.version).slice(0, 100), zapRunId]
      );
    }

    await stopLeftoverZapScans();
    await configureZapPolicyAndExclusions();

    // 1. Authenticate to DVWA and configure ZAP replacer rule for session cookie
    await logStage('Attempting DVWA test-account authentication and configuring session-cookie replacer.', 10);
    const cookieHeader = await authenticateDvwa(scope.url).catch(() => null);
    if (cookieHeader) {
      await logStage('DVWA authentication confirmed and session cookie configured in ZAP (value redacted from logs).', 15);
      await zapRequest('/JSON/replacer/action/removeRule/', { description: 'DVWA_Auth_Cookie' }, 10000).catch(() => {});
      await zapRequest('/JSON/replacer/action/addRule/', {
        description: 'DVWA_Auth_Cookie',
        enabled: 'true',
        matchType: 'REQ_HEADER',
        matchRegex: 'false',
        matchString: 'Cookie',
        replacement: cookieHeader,
        initiators: '',
      }, 10000);
    } else {
      await logStage('DVWA authentication could not be confirmed; ZAP may only see unauthenticated pages.', 15);
    }

    // 2. Spider
    await logStage('Starting bounded recursive spider crawl of the configured DVWA URL.', 20);
    const spiderRes = await zapRequestWithRetry('/JSON/spider/action/scan/', {
      url: zapTargetUrl,
      recurse: 'true',
      maxChildren: 15,
    }, 30000, 2);
    jobState.spiderScanId = spiderRes.scan;

    await pollZapStatus({
      scanId,
      statusEndpoint: '/JSON/spider/view/status/',
      stopEndpoint: '/JSON/spider/action/stop/',
      zapJobId: spiderRes.scan,
      timeoutMs: 180000,
      toolRunId: zapRunId,
      offset: 20,
      scale: 20,
      mapScanProgress: scalePct,
    });
    await logStage(`Spider crawl completed (ZAP spider job ${spiderRes.scan}). Starting active scan.`, 40);

    // 3. Active Scan with tuned DVWA policy
    const ascanRes = await zapRequestWithRetry('/JSON/ascan/action/scan/', {
      url: zapTargetUrl,
      recurse: 'true',
      scanPolicyName: SCAN_POLICY_NAME,
    }, 30000, 2);
    jobState.activeScanId = ascanRes.scan;

    await pollZapStatus({
      scanId,
      statusEndpoint: '/JSON/ascan/view/status/',
      stopEndpoint: '/JSON/ascan/action/stop/',
      zapJobId: ascanRes.scan,
      timeoutMs: 540000,
      toolRunId: zapRunId,
      offset: 40,
      scale: 50,
      mapScanProgress: scalePct,
    });
    await logStage(`Active scan completed (ZAP active-scan job ${ascanRes.scan}). Retrieving alerts.`, 90);

    // 4. Import alerts as JSON evidence
    const alertsRes = await zapRequestWithRetry('/JSON/core/view/alerts/', {
      baseurl: zapTargetUrl,
    }, 45000, 2);
    const alerts = alertsRes.alerts || [];
    const riskRank = { high: 0, medium: 1, low: 2, info: 3 };
    const grouped = deduplicateZapAlerts(alerts, zapTargetUrl, scope.url)
      .sort((a, b) => (riskRank[mapZapRisk(a.primary.risk)] ?? 4) - (riskRank[mapZapRisk(b.primary.risk)] ?? 4));
    await logStage(
      `Alert export completed. Retrieved ${alerts.length} raw alert instances (${grouped.length} unique endpoint/rule findings).`,
      95
    );

    await fs.mkdir(EVIDENCE_DIR, { recursive: true });
    const jsonPath = path.join(EVIDENCE_DIR, `scan-${scanId}.json`);
    await fs.writeFile(jsonPath, JSON.stringify(alerts, null, 2), 'utf8');

    for (let i = 0; i < grouped.length; i++) {
      const { primary: a, mappedUrl, occurrences, sampleUrls, sampleAttacks } = grouped[i];
      const priority = ['high', 'medium'].includes(mapZapRisk(a.risk));
      const msgEvidence = (priority || i < 60)
        ? await fetchMessageEvidence(a.messageId || a.sourceMessageId)
        : { requestText: null, responseText: null };

      const evidenceObj = {
        url: mappedUrl,
        occurrences,
        sampleUrls,
        sampleAttacks,
        method: a.method,
        param: a.param,
        attack: a.attack,
        evidence: a.evidence,
        cweid: a.cweid,
        wascid: a.wascid,
        pluginId: a.pluginId,
        confidence: a.confidence,
        other: a.other,
      };

      await pool.execute(
        `INSERT INTO findings (scan_id, title, description, severity, category, affected_url, evidence, remediation, source_tool, http_method, affected_parameter, payload, request_evidence, response_evidence, references_text)
         VALUES (?, ?, ?, ?, 'web_vulnerability', ?, ?, ?, 'OWASP ZAP', ?, ?, ?, ?, ?, ?)`,
        [
          scanId,
          String(a.alert || a.name || 'ZAP Alert').slice(0, 200),
          a.description || '',
          mapZapRisk(a.risk),
          String(mappedUrl || scope.url).slice(0, 500),
          JSON.stringify(evidenceObj, null, 2),
          a.solution || '',
          a.method || null,
          a.param || null,
          a.attack ? sanitize(a.attack, 1500) : null,
          msgEvidence.requestText,
          msgEvidence.responseText,
          [a.reference, a.cweid ? `CWE-${a.cweid}` : null].filter(Boolean).join('\n') || null,
        ]
      );
    }

    const summaryMsg = `Completed. Spider job ${spiderRes.scan}; active-scan job ${ascanRes.scan}; ${alerts.length} raw alerts deduplicated into ${grouped.length} findings.`;

    await pool.execute(
      `UPDATE tool_runs SET status='completed', completed_at=NOW(), duration_ms=?, progress_pct=100, stdout_text=?, parsed_results=?, exit_code=0 WHERE id=?`,
      [
        Date.now() - zapStarted,
        [...workflow, summaryMsg].join('\n'),
        JSON.stringify({
          spider_scan_id: spiderRes.scan,
          active_scan_id: ascanRes.scan,
          policy: SCAN_POLICY_NAME,
          raw_alert_count: alerts.length,
          imported_finding_count: grouped.length,
        }),
        zapRunId,
      ]
    );
    if (manageScanLifecycle) {
      await pool.execute(
        `UPDATE scans SET status = 'completed', evidence_path = ?, completed_at = NOW(), duration_ms=?, progress_pct=100, stdout_text=?, exit_code=0 WHERE id = ?`,
        [
          jsonPath,
          Date.now() - zapStarted,
          summaryMsg,
          scanId,
        ]
      );
    } else {
      await pool.execute(
        `UPDATE scans SET evidence_path = ?, progress_pct = ? WHERE id = ?`,
        [jsonPath, scalePct(100), scanId]
      );
    }

    return { jsonPath, alertCount: alerts.length, findingCount: grouped.length };
  } catch (err) {
    const msg = String(err?.message || err || 'ZAP scan failed');
    const cancelled = jobState.cancelled || msg === 'Scan cancelled by user';

    if (zapRunId !== null) {
      await pool.execute(
        `UPDATE tool_runs
         SET status=?,
             completed_at=NOW(),
             duration_ms=?,
             stdout_text=?,
             error_message=?,
             stderr_text=?
         WHERE id=? AND status IN ('running', 'pending')`,
        [
          cancelled ? 'cancelled' : 'failed',
          Date.now() - zapStarted,
          workflow.join('\n') || null,
          msg,
          msg,
          zapRunId,
        ]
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
        [msg, Date.now() - zapStarted, msg, scanId]
      );
    }

    throw err;
  } finally {
    activeZapJobs.delete(scanId);
  }
}

/**
 * Retrieve HTTP traffic history recorded by ZAP with sensitive values redacted.
 */
export async function getZapHistory(start = 0, count = 100) {
  const data = await zapRequest('/JSON/core/view/messages/', {
    start,
    count,
  }, 15000);

  const messages = data.messages || [];
  return messages.map((m) => ({
    ...m,
    requestHeader: m.requestHeader ? sanitize(m.requestHeader, 8000) : m.requestHeader,
    requestBody: m.requestBody ? sanitize(m.requestBody, 8000) : m.requestBody,
    responseHeader: m.responseHeader ? sanitize(m.responseHeader, 8000) : m.responseHeader,
    responseBody: m.responseBody ? sanitize(m.responseBody, 8000) : m.responseBody,
  }));
}
