VulneraLens codebase handover (Updated)
Scope: Summarizes the current verified architecture, database schema, backend API, frontend components, scanner pipelines, and AI workflow.

1. Project overview
   VulneraLens is a browser-based workspace for creating security assessments of a configured local DVWA target, running reconnaissance and web-scanning tools (individually or via the sequential All Scanners pipeline), collecting findings and evidence, requesting advisory AI triage, recording human verification decisions, auditing platform activity, and exporting confirmed-findings PDF reports.

   Its intended users are assessors and administrators. Both roles can create/edit/archive assessments, view Targets & Scope, run/cancel scans, review and archive findings, inspect redacted ZAP traffic, update their own display name and password, and export PDF reports; administrators additionally manage platform user accounts and inspect the full Audit Log.

   The architecture is a React 19 + Vite + Tailwind CSS frontend and an Express 5 API backed by MySQL/MariaDB (mysql2). In the active hybrid Windows + Docker workflow, the frontend and backend run on Windows against local MariaDB (127.0.0.1:3306), while OWASP DVWA, OWASP ZAP, and on-demand Nikto containers run in Docker.

2. Project structure
   Root
   - README.md and PROJECT_CONTEXT.md: Project overview, implemented features, and setup commands.
   - docker-compose.yml: Defines dvwa (vulnerables/web-dvwa:latest, 512m limit), zap (ghcr.io/zaproxy/zaproxy:stable, 2g limit, -Xmx1536m), on-demand nikto (profiles: ["tools"]), plus optional full-stack db, backend, and frontend services.
   - backend/schema.sql: Schema definition and idempotent ALTER TABLE / CREATE TABLE IF NOT EXISTS statements.
   - backend/nikto.Dockerfile: Lightweight Debian + Perl + Nikto 2.6.1 image (vulneralens-nikto:local) used when nikto is not installed natively on Windows.
   - backend/.env.example: Environment template for DB, JWT, admin seed credentials, DVWA scope, ZAP API, and AI providers.
   - backend/scripts/init-db.js, seed-demo.js, and test-db.js: Schema initializer, initial admin seed script, and connectivity check.
   - backend/src/server.js: Validates JWT_SECRET, runs reconcileStaleScans(), and starts the Express listener on port 5050.
   - backend/src/app.js: Configures restricted CORS, security headers (X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Cache-Control), auth rate limiting, 100kb JSON limit, API routes, /api/reports, 404, and error handling.
   - backend/src/config/db.js: MySQL connection pool and checkDatabase().
   - backend/src/middleware/auth.js: Bearer JWT verification (HS256) and role authorization (including deactivated user checks).
   - backend/src/utils/validators.js and backend/src/utils/audit.js: Input validation, checkTargetScope(), and non-blocking logAudit() persistence to audit_logs.
   - backend/src/routes/: admin.js, assessments.js, auth.js, findings.js, health.js, scans.js, targets.js, zapHistory.js.
   - backend/src/services/: allScans.js, nmapDns.js, nikto.js, zap.js, ai.js.
   - frontend/src/App.jsx, api.js, index.css: Application shell, folder-tab assessment navigation, breadcrumb trail, administration views, and shared API client (api(), downloadReport()).
   - frontend/src/components/: Login.jsx, GlobalDashboard.jsx, Assessments.jsx, Targets.jsx, AssessmentDetail.jsx, GlobalFindings.jsx, FindingPanels.jsx, GlobalReports.jsx, TrafficHistory.jsx, AccountSettings.jsx, ConfirmDialog.jsx, ui.jsx.

3. Architecture and data flow
   - Startup: server.js validates JWT_SECRET, calls reconcileStaleScans() to mark any interrupted queued/running scans as failed, and listens on port 5050. Vite proxies /api from 5173 to 127.0.0.1:5050.
   - Authentication: Public self-registration is disabled (Login.jsx is sign-in only). Initial administrator seeding uses npm run db:seed (backend/scripts/seed-demo.js), and administrators create/deactivate/reactivate accounts and change roles from the Users view (admin.js, auth.js). Users can update their own display name and password via AccountSettings.jsx. logout() calls POST /api/auth/logout before clearing the JWT.
   - Assessment & Target Binding: POST /api/assessments automatically binds the configured DVWA_TARGET_URL in assessment_targets. POST /api/targets returns 403 and logs a Target blocked audit event.
   - Scanning: POST /api/scans validates assessment/target authorization and checkTargetScope(), creates a scans row, logs Scan started, and dispatches runAllScans(), runNmapDnsScan(), runZapScan(), or runNiktoScan() asynchronously, logging Scan completed or Scan failed on completion.

4. Application startup & database analysis
   Main tables in backend/schema.sql:
   - users: id, name, email, password_hash, role (administrator, assessor), deactivated_at.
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
   - POST /auth/login, POST /auth/logout, GET /auth/me, POST /auth/update-profile, POST /auth/change-password: JWT login, audited sign-out, session profile, and self-service profile/password updates (POST /auth/register is admin-only).
   - GET, POST /assessments, PUT /assessments/:id, POST /assessments/:id/archive|restore: Assessment lifecycle (editing archived assessments blocked with 403).
   - GET /assessments/:id/dashboard: Live active-only aggregation (archived_at IS NULL on scans and findings).
   - GET /assessments/:id/report: Generates confirmed-only PDF (PDFKit) with methodology & framework references, saves copy to backend/evidence/reports/, inserts reports row, and logs PDF report exported.
   - GET /targets, GET /targets/status, POST /targets: Returns configured DVWA target, checks live reachability, and blocks (403) arbitrary targets.
   - GET, POST /scans, POST /scans/:id/cancel, POST /scans/:id/archive|restore, GET /scans/:id/details: Scan orchestration (all, nmap_dns, zap, nikto), cancellation, archival, and tool_runs inspection.
   - GET, POST /findings, POST /findings/:id/analyze, GET, POST /findings/:id/reviews, POST /findings/:id/archive|restore: Findings management (excluding archived scans/assessments from active list), scope check, AI triage, human verification, and archival.
   - GET, POST /admin/users, POST /admin/users/:id/deactivate|reactivate|role, GET /admin/audit-log: Administrator-only user management and unified audit trail (audit_logs + legacy assessor_reviews/ai_logs).
   - GET /zap-history, GET /reports: Redacted ZAP proxy history and global assessment report summaries.

7. Frontend reference
   - App.jsx: Sidebar with Operations (Dashboard, Assessments, Targets & Scope, Findings, Reports, Traffic History) and Administration (Users, Audit Log), plus AccountSettings accessible from the profile bar; breadcrumb reflects selected assessment tab; folder-style assessment tabs (Overview, Scan Activity, Findings, Reports).
   - AssessmentDetail.jsx & GlobalFindings.jsx: Share FindingRow, AiPanel, WalkthroughPanel, and ReviewPanel (FindingPanels.jsx) for consistent expandable rows, severity/status filters, pagination, and evidence-grounded DVWA walkthroughs. Scan Activity displays the live green/red DVWA reachability pill and All Scanners sequential option.
   - Assessments.jsx: Icon action buttons (Open, Edit, Archive, Restore) and inline edit form.
   - Targets.jsx: Read-only Targets & Scope page displaying scope boundaries, live reachability check, and registered targets.
   - TrafficHistory.jsx: Method, status-class, and text filtering over redacted ZAP messages.
   - AccountSettings.jsx & ConfirmDialog.jsx: Self-service display name/password updates and confirmation modal dialogs.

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
    - Assessment dashboard: GET /api/assessments/:id/dashboard executes live SQL GROUP BY queries over non-archived findings and scans for severity, category, and verification status (open, confirmed, false_positive, mitigated).
    - Global dashboard: GlobalDashboard.jsx aggregates active assessments, findings, and scans (each filtering archived_at IS NULL, including parent scan/assessment archival checks in GET /api/findings).
    - Global report summary: GET /api/reports computes scan, finding, and confirmed counts across active assessments.
    - PDF generation: GET /api/assessments/:id/report filters strictly to f.status = 'confirmed', f.archived_at IS NULL, and s.archived_at IS NULL. The generated PDF includes assessment info, authorized target scope, executive summary counts, assessment methodology & framework references (OWASP Top 10, OWASP WSTG v4.2, CWE, NIST SP 800-115), scan & tool execution summaries, confirmed findings with AI triage, assessor review history, redacted evidence, and remediation. Copies are saved under backend/evidence/reports/ and logged in the reports table.

12. Docker and development environment
    - Active hybrid workflow: The Express backend (5050) and React/Vite frontend (5173) run on Windows against local XAMPP MariaDB (127.0.0.1:3306), while dvwa (8080, 512m limit), zap (8090, 2g limit, -Xmx1536m), and the on-demand nikto tool container (profiles: ["tools"]) run in Docker Compose (docker compose up -d dvwa zap).
    - Optional full-stack Compose services (db, backend, frontend) are also defined in docker-compose.yml for containerized demos, though backend inside Compose targets host.docker.internal:3306 by default and requires schema initialization (npm run db:init) before first use.
    - Development-oriented defaults in Compose (such as ZAP api.disablekey=true and default DVWA credentials) are strictly for isolated local lab use and must not be exposed on untrusted networks.

13. Current development status
    Implemented and verified:
    - Admin-managed user provisioning, role management, deactivation/reactivation, JWT auth, AccountSettings.jsx, and initial admin seed script (npm run db:seed).
    - Assessment create/edit/archive/restore, fixed DVWA target binding, Targets & Scope page, and live reachability indicator in Scan Activity.
    - Individual (nmap_dns, zap, nikto) and sequential (all) scanners with cancellation, startup stale-scan reconciliation, tool_runs timeline, and evidence persistence (backend/evidence/).
    - Deduplicated ZAP alerts, redacted HTTP message evidence, TrafficHistory filtering, unified FindingRow + evidence-led DVWA walkthroughs, AI triage (ai_classification, multi-provider chain + offline-template fallback), human review transactions, comprehensive audit_logs, and confirmed-only PDF reports logged in reports.

    Remaining operational/security considerations:
    - Confirming findings and running AI triage across a representative sample before final presentation (scanner findings default to open).
    - AI redaction is regex-based (sanitize()); avoid scanning real secrets or non-lab systems.
    - ALLOWED_TARGET_HOSTS checks target URL hostnames rather than resolved IPs, and JWTs are stored in browser localStorage.
    - No formal automated unit-test suite (Jest/Vitest) is configured; verification relies on vite build, node --check, and end-to-end API/scanner runs.

14. Developer priority guide
    - README.md and PROJECT_CONTEXT.md — Setup instructions, environment variables, and implemented feature overview.
    - docker-compose.yml, backend/nikto.Dockerfile, and backend/.env.example — Hybrid Windows + Docker topology and configuration.
    - backend/schema.sql and backend/scripts/ — Schema tables, incremental ALTER statements, init-db.js, seed-demo.js, and test-db.js.
    - backend/src/server.js, app.js, config/db.js, and utils/audit.js — Startup reconciliation, CORS/security headers, rate limiting, and audit logging.
    - backend/src/middleware/auth.js, routes/auth.js, and routes/admin.js — JWT auth, account lifecycle, and unified audit log endpoint.
    - backend/src/routes/assessments.js, targets.js, scans.js, findings.js, and zapHistory.js — Core REST API, scope lock, review workflow, and PDF reporting.
    - backend/src/services/ — allScans.js, nmapDns.js, nikto.js, zap.js, and ai.js.
    - frontend/src/App.jsx, api.js, index.css, and components/ — Navigation shell, shared FindingPanels.jsx, AssessmentDetail.jsx, GlobalFindings.jsx, Targets.jsx, TrafficHistory.jsx, GlobalReports.jsx, AccountSettings.jsx, and ConfirmDialog.jsx.
