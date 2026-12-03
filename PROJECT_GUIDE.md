VulneraLens codebase handover (Updated)
Scope: Summarizes the current verified architecture, database schema, backend API, frontend components, scanner pipelines, and AI workflow.

1. Project overview
   VulneraLens is a browser-based workspace for creating security assessments of a configured local DVWA target, running reconnaissance and web-scanning tools (individually or via the sequential All Scanners pipeline), collecting findings and evidence, requesting advisory AI triage, recording human verification decisions, auditing platform activity, and exporting confirmed-findings PDF reports.

   Its intended users are assessors and administrators. Both roles can create/edit/archive assessments, view Targets & Scope, run/cancel scans, review and archive findings, inspect redacted ZAP traffic, and export PDF reports; administrators additionally have access to the Users list and full Audit Log.

   The architecture is a React 19 + Vite + Tailwind CSS frontend and an Express 5 API backed by MySQL/MariaDB (mysql2). In the active hybrid Windows + Docker workflow, the frontend and backend run on Windows against local MariaDB (127.0.0.1:3306), while OWASP DVWA, OWASP ZAP, and on-demand Nikto containers run in Docker.

2. Project structure
   Root
   - README.md and PROJECT_CONTEXT.md: Project overview, implemented features, and setup commands.
   - docker-compose.yml: Defines dvwa (vulnerables/web-dvwa:latest, 512m limit), zap (ghcr.io/zaproxy/zaproxy:stable, 2g limit, -Xmx1536m), on-demand nikto (profiles: ["tools"]), plus optional full-stack db, backend, and frontend services.
   - backend/schema.sql: Schema definition and idempotent ALTER TABLE / CREATE TABLE IF NOT EXISTS statements.
   - backend/nikto.Dockerfile: Lightweight Debian + Perl + Nikto 2.6.1 image (vulneralens-nikto:local) used when nikto is not installed natively on Windows.
   - backend/.env.example: Environment template for DB, JWT, DVWA scope, ZAP API, and AI providers.
   - backend/scripts/init-db.js and test-db.js: Database initializer and connectivity check.
   - backend/src/server.js: Validates JWT_SECRET, runs reconcileStaleScans(), and starts the Express listener on port 5050.
   - backend/src/app.js: Configures restricted CORS, security headers (X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Cache-Control), auth rate limiting, 100kb JSON limit, API routes, /api/reports, 404, and error handling.
   - backend/src/config/db.js: MySQL connection pool and checkDatabase().
   - backend/src/middleware/auth.js: Bearer JWT verification (HS256) and role authorization.
   - backend/src/utils/validators.js and backend/src/utils/audit.js: Input validation, checkTargetScope(), and non-blocking logAudit() persistence to audit_logs.
   - backend/src/routes/: admin.js, assessments.js, auth.js, findings.js, health.js, scans.js, targets.js, zapHistory.js.
   - backend/src/services/: allScans.js, nmapDns.js, nikto.js, zap.js, ai.js.
   - frontend/src/App.jsx, api.js, index.css: Application shell, folder-tab assessment navigation, breadcrumb trail, administration views, and shared API client (api(), downloadReport()).
   - frontend/src/components/: Login.jsx, GlobalDashboard.jsx, Assessments.jsx, Targets.jsx, AssessmentDetail.jsx, GlobalFindings.jsx, FindingPanels.jsx, GlobalReports.jsx, TrafficHistory.jsx, ui.jsx.

3. Architecture and data flow
   - Startup: server.js validates JWT_SECRET, calls reconcileStaleScans() to mark any interrupted queued/running scans as failed, and listens on port 5050. Vite proxies /api from 5173 to 127.0.0.1:5050.
   - Authentication: Login.jsx calls /api/auth/register or /api/auth/login, stores the JWT in localStorage, and verifies it via /api/auth/me. logout() calls POST /api/auth/logout before clearing the token. First registered user is administrator; subsequent self-registrations default to assessor.
   - Assessment & Target Binding: POST /api/assessments automatically binds the configured DVWA_TARGET_URL in assessment_targets. POST /api/targets returns 403 and logs a Target blocked audit event.
   - Scanning: POST /api/scans validates assessment/target authorization and checkTargetScope(), creates a scans row, logs Scan started, and dispatches runAllScans(), runNmapDnsScan(), runZapScan(), or runNiktoScan() asynchronously, logging Scan completed or Scan failed on completion.

4. Application startup & database analysis
   Main tables in backend/schema.sql:
   - users: id, name, email, password_hash, role (administrator, assessor).
   - assessments: name, description, status (draft, in_progress, completed, archived), created_by, archived_at, status_before_archive.
   - targets & assessment_targets: Authorized lab targets and many-to-many assessment links.
   - scans & tool_runs: Scan runs (queued, running, completed, failed), per-tool step records (DNS Enumeration, Nmap, Nikto, OWASP ZAP), progress %, durations, commands, versions, stdout/stderr, and parsed JSON.
   - findings: Severity (info, low, medium, high, critical), status (open, confirmed, false_positive, mitigated), HTTP metadata, redacted request/response evidence, archived_at, and AI fields (ai_classification, ai_explanation, ai_root_cause, ai_triggered_fields, ai_affected_location, ai_reproduction_steps, ai_severity, ai_confidence, ai_remediation, ai_model, ai_analyzed_at).
   - assessor_reviews: Append-only review history (confirmed, false_positive, needs_retest, mitigated), remarks, assessor ID, timestamp.
   - ai_logs: Redacted payloads and AI responses linked to findings and users.
   - audit_logs: Unified audit trail (user_id, actor_name, action, entity_type, entity_id, entity_label, status, details, ip_address, created_at).
   - reports: Persisted metadata (assessment_id, generated_by, file_path, created_at) for exported PDFs stored under backend/evidence/reports/.

5. Security controls & safeguards
   - app.js: Restricted CORS origins (localhost:5173, 127.0.0.1:5173), security headers (X-Content-Type-Options: nosniff, X-Frame-Options: DENY, Referrer-Policy: no-referrer, Cache-Control: no-store), 100kb JSON limit, and per-IP auth rate limiting (30 requests / 15 min).
   - validators.js & findings.js: checkTargetScope() restricts both scans and manual finding HTTP URLs to ALLOWED_TARGET_HOSTS.
   - ai.js & zap.js: sanitize() redacts authorization/cookie headers, Bearer tokens, JWTs, session IDs, credentials, and emails before AI calls, in request_evidence/response_evidence, and in /api/zap-history.

6. Backend reference (API endpoints under /api)
   - GET /health, GET /health/db: Process and MariaDB health checks (public).
   - POST /auth/register, POST /auth/login, POST /auth/logout, GET /auth/me: Registration, JWT login, audited sign-out, and session profile.
   - GET, POST /assessments, PUT /assessments/:id, POST /assessments/:id/archive|restore: Assessment lifecycle (editing archived assessments blocked with 403).
   - GET /assessments/:id/dashboard: Live active-only aggregation (archived_at IS NULL on scans and findings).
   - GET /assessments/:id/report: Generates confirmed-only PDF (PDFKit), saves copy to backend/evidence/reports/, inserts reports row, and logs PDF report exported.
   - GET /targets, GET /targets/status, POST /targets: Returns configured DVWA target, checks live reachability, and blocks (403) arbitrary targets.
   - GET, POST /scans, POST /scans/:id/cancel, POST /scans/:id/archive|restore, GET /scans/:id/details: Scan orchestration (all, nmap_dns, zap, nikto), cancellation, archival, and tool_runs inspection.
   - GET, POST /findings, POST /findings/:id/analyze, GET, POST /findings/:id/reviews, POST /findings/:id/archive|restore: Findings management, scope check, AI triage, human verification, and archival.
   - GET /admin/users, GET /admin/audit-log: Administrator-only user list and unified audit trail (audit_logs + legacy assessor_reviews/ai_logs).
   - GET /zap-history, GET /reports: Redacted ZAP proxy history and global assessment report summaries.

7. Frontend reference
   - App.jsx: Sidebar with Operations (Dashboard, Assessments, Targets & Scope, Findings, Reports, Traffic History) and Administration (Users, Audit Log); breadcrumb reflects selected assessment tab; folder-style assessment tabs (Overview, Scan Activity, Findings, Reports).
   - AssessmentDetail.jsx & GlobalFindings.jsx: Share FindingRow, AiPanel, WalkthroughPanel, and ReviewPanel (FindingPanels.jsx) for consistent expandable rows, severity/status filters, pagination, and evidence-grounded DVWA walkthroughs. Scan Activity displays the live green/red DVWA reachability pill and All Scanners sequential option.
   - Assessments.jsx: Icon action buttons (Open, Edit, Archive, Restore) and inline edit form.
   - Targets.jsx: Read-only Targets & Scope page displaying scope boundaries, live reachability check, and registered targets.
   - TrafficHistory.jsx: Method, status-class, and text filtering over redacted ZAP messages.

8. Scanner integrations
   - Nmap + DNS (nmapDns.js): Runs dns.lookup and nmap -sV -T4 -p 1-100,<port> -oX <xml>, saves XML to backend/evidence/nmap/, and imports DNS/port findings.
   - OWASP ZAP (zap.js): Maps localhost:8080/127.0.0.1:8080 to http://dvwa/, authenticates to /login.php (auto-running /setup.php if needed), excludes logout.php and setup.php, creates VulneraLens-DVWA policy (2 threads, 25ms delay, disables 40026, 10104, and non-MySQL time-based SQLi), polls with retry tolerance and cancellation support, deduplicates alerts, fetches redacted request/response messages (prioritizing high/medium findings), and saves JSON to backend/evidence/zap/.
   - Nikto (nikto.js): Runs local nikto or falls back to docker run --rm --network vulneralens_default vulneralens-nikto:local -host http://dvwa/ -nointeractive -maxtime 120s, parses [code] prefixes into exact paths, saves text evidence to backend/evidence/nikto/, and supports cancellation.
   - All Scanners (allScans.js): Runs Nmap + DNS (0-20%), Nikto (20-45%), and OWASP ZAP (45-100%) sequentially under one scan record with shared tool_runs timeline and cancellation propagation.

9. AI integration (backend/src/services/ai.js)
   - Provider chain: Tries preferred AI_PROVIDER (openai/Groq or gemini), then secondary configured provider, then localFallbackAnalysis() (offline-template). Gemini falls back from GEMINI_MODEL to gemini-3.5-flash-lite if needed; extractJsonObject() safely parses JSON responses.
   - Outputs: classification (confirmed_vulnerability, potential_vulnerability, informational, likely_false_positive, insufficient_evidence), explanation, root_cause, triggered_fields, affected_location, reproduction_steps, severity, confidence, and remediation.

10. Finding lifecycle and verification
    - Scanner and manual findings default to open (Pending Review).
    - AI analysis is strictly advisory and never alters findings.status or findings.severity.
    - Human assessors submit decisions (confirmed, false_positive, needs_retest -> mapped to open, mitigated) with mandatory remarks and optional severity override inside a DB transaction, recorded in both assessor_reviews and audit_logs.
    - Only confirmed, non-archived findings from non-archived scans are exported into PDF reports.

11. Dashboard and reporting
Assessment dashboard: GET /api/assessments/:id/dashboard issues fresh SQL GROUP BY queries over findings and scans for severity, category, and status. It is not using precomputed counters.
Global dashboard: GlobalDashboard.jsx fetches assessment, finding, and scan lists and counts them in the browser. The findings route excludes archived findings by default, but does not exclude findings whose scans or assessments are archived. The assessment dashboard queries likewise do not filter archived findings/scans.
Global report summary: GET /api/reports computes scan, finding, and confirmed counts with SQL and excludes archived assessments, scans, and findings.
PDF: assessments.js filters to f.status = 'confirmed', f.archived_at IS NULL, and s.archived_at IS NULL, then orders by severity and ID. This is the actual enforcement that keeps unconfirmed findings out of the PDF.
The PDF includes scan/tool summaries, confirmed finding details, evidence and remediation when present. It is generated in memory and streamed; it is not persisted to the reports table.
The report query does not filter out an archived assessment itself. The global list hides archived assessments, but a caller with an ID can still request the report endpoint for one. 12. Docker and development environment
The Compose file defines:

Service Configuration and purpose
db mariadb:10.4; host port 3307 maps to container 3306; persistent db_data volume; creates database vulneralens_db; healthcheck configured.
dvwa vulnerables/web-dvwa:latest; host port 8080 maps to container 80.
zap ghcr.io/zaproxy/zaproxy:stable; host port 8090; starts daemon on 0.0.0.0:8090. Compose disables the API key and permits API addresses using a broad regex.
backend Built from backend/Dockerfile; API port 5050; installs Nmap and Nikto; receives JWT, database, target, ZAP, DVWA, and AI environment variables. Depends on DVWA and ZAP, but not the db service.
frontend Built from frontend/Dockerfile; Vite port 5173; proxies API requests to http://backend:5050; depends on backend.
Important Compose issue
The db service is exposed to the host on 3307, but the backend is configured to connect to host.docker.internal:3306. From inside the backend container, this points at the host’s port 3306—not the Compose database’s internal service address (db:3306) and not its mapped host port 3307. The backend also has no depends_on: db. As written, the Compose database is not correctly wired to the backend.

Compose also starts the backend without running db:init; the MariaDB image creates the database, but the application tables come from schema.sql. A full docker compose up --build therefore does not, by itself, apply the application schema.

The Compose file exposes several development-oriented defaults: a fallback JWT secret, blank database password, default DVWA credentials, and ZAP with its API key disabled. The ZAP daemon and other service ports are published on the host. This configuration should not be treated as production-ready.

Evidence directories are not mounted as Compose volumes. Nmap XML, ZAP JSON, and Nikto text evidence written inside the backend container may be lost when that container is replaced, although some output is separately recorded in the database.

Commands
These are based on the documented npm scripts and Compose service names:

The README documents docker compose up --build; the other Compose commands use the service names and standard Compose operations. Do not add -v to down if you want to retain the MariaDB volume. In PowerShell, use Set-Location backend rather than the README’s Unix-style cd backend && … if that syntax is inconvenient.

13. Current development status
    Implemented in source
    JWT login/registration, bcrypt password hashing, and role checks.
    Assessment create/list/update/archive/restore.
    Fixed configured DVWA target lookup, assignment, and reachability check.
    Asynchronous Nmap/DNS, ZAP, and Nikto flows, including scan/tool-run status and evidence handling.
    Manual findings, AI analysis fields, review history, dashboards, admin user/audit read views, and PDF generation.
    Frontend pages for the main workflows.
    These are source-level implementations; they have not been exercised end-to-end in this analysis.

Partial, inconsistent, or absent
Docker database connectivity and schema initialization: Compose’s backend DB host/port does not point to the Compose DB, and Compose does not run the schema initializer.
Finding archive UI: GlobalFindings.jsx calls /findings/:id/archive and /findings/:id/restore, but findings.js defines neither endpoint. Those UI actions will fail.
Target management UI: Targets.jsx is not mounted, and backend target POST is intentionally disabled.
Report persistence: the reports table is defined but not used by PDF generation.
Demo seeding/tests: the seed script is empty; no test script or test files were found in the inspected project tree.
README discrepancies: source supports Nikto and multiple AI providers; Nmap’s actual port arguments differ from the project-context description.
Evidence durability: Compose has no evidence volume.
No background worker: scan execution is fire-and-forget inside the API process. A process/container restart can interrupt a scan and leave a database row in queued or running.
Archive filtering: the assessment dashboard and findings list can include findings associated with archived scans/assessments; totals can therefore disagree with active-only scan and report lists.
First-user bootstrap: anyone who can reach an uninitialized public registration endpoint can become the first administrator.
Confirmed fragile or security-sensitive areas
ZAP is configured with API-key protection disabled and a permissive address regex, while the port is published. Restrict its network exposure and API access before anything beyond an isolated lab.
The Compose JWT fallback is a known development value; production must require a strong secret.
The AI redaction is regex-based and cannot guarantee all sensitive scanner evidence is removed before an external provider receives it.
Review/access checks are role-based but not resource-owner-based: assessors can access other assessors’ assessment data.
The target scope checks the URL hostname against a configured allow-list. It does not independently verify the resolved IP address is loopback/internal, so hostname resolution and runtime network boundaries matter.
Scan output and findings can contain request/response material. The frontend displays these details to authorized users; manage database access and retention accordingly.
The frontend keeps the JWT in localStorage, making token protection dependent on the browser’s script-execution security.
These are code/configuration observations, not proof of exploitability in a particular deployment.

14. Developer priority guide
    README.md — Learn the intended scope and documented commands. Before relying on any feature description, compare it with source.
    docker-compose.yml and backend/.env.example — Understand service topology and configuration first; resolve DB wiring and development defaults before expecting a working deployment.
    backend/schema.sql — Learn entities, status enums, foreign keys, and incremental columns. This explains what the code can persist.
    backend/src/server.js, backend/src/app.js, backend/src/config/db.js — Understand startup, middleware order, route registration, database connectivity, and error handling.
    backend/src/middleware/auth.js and backend/src/routes/auth.js — Understand identity, token contents, roles, and the first-account bootstrap behavior.
    backend/src/routes/assessments.js and backend/src/routes/targets.js — Follow the fixed-target assessment lifecycle and understand the dashboard/report endpoints.
    backend/src/routes/scans.js and backend/src/utils/validators.js — Learn how scan requests are validated, recorded, and dispatched before diving into tool-specific code.
    backend/src/services/nmapDns.js, backend/src/services/zap.js, and backend/src/services/nikto.js — Study one scanner at a time: command/API calls, timeouts, output parsing, evidence, and finding inserts.
    backend/src/routes/findings.js and backend/src/services/ai.js — Understand finding persistence, AI boundaries, redaction, provider fallback, and human review status changes.
    frontend/src/App.jsx, frontend/src/api.js, and frontend/src/components/AssessmentDetail.jsx — Understand navigation, API calls, and the central per-assessment UI.
    frontend/src/components/GlobalDashboard.jsx, frontend/src/components/GlobalFindings.jsx, frontend/src/components/GlobalReports.jsx, and frontend/src/components/TrafficHistory.jsx — Compare global views with their backend data sources; this is where the archive-route mismatch and filtering behavior become visible.
    backend/scripts/init-db.js, backend/scripts/test-db.js, and backend/package.json — Learn how to initialize/check the database and what development commands actually exist.
