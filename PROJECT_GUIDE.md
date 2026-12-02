VulneraLens codebase handover
Scope: This is a source-code inspection, not a runtime test or security audit. I made no file changes. I distinguish code that exists from behavior that still depends on runtime configuration or has apparent gaps. The worktree was clean during inspection.

1. Project overview
   VulneraLens is a browser-based workspace for creating security assessments of a configured local DVWA target, running reconnaissance and web-scanning tools, collecting findings and evidence, asking an AI provider for advisory analysis, recording human review decisions, and exporting reports.

Its intended users are assessors and administrators. The role distinction is limited: both roles can create assessments, run scans, review findings, and access most assessment data; administrators additionally have access to user and audit-log views.

The architecture is a React frontend served by Vite and an Express API backed by MySQL/MariaDB. The API also launches Nmap, Nikto, and OWASP ZAP workflows and calls configured AI providers. Database writes use SQL directly in route handlers and scanner services; there is no separate model or repository layer.

Technologies: React 19, Vite, Tailwind CSS, Node.js 20, Express 5, MySQL/MariaDB via mysql2, JWT, bcrypt, Nmap, Nikto, OWASP ZAP, Gemini/OpenAI-compatible/Ollama integrations, and PDFKit. The dependency manifests are backend/package.json, frontend/package.json, and the root package.json.

2. Project structure
   Root
   File/folder Purpose and importance
   README.md Intended features and basic setup commands. Treat its claims as documentation, not proof of runtime behavior.
   PROJECT_CONTEXT.md Handover-style feature notes and limitations; also needs to be checked against source.
   docker-compose.yml Defines MariaDB, DVWA, ZAP, backend, and frontend containers. See the important database connectivity caveat in section 12.
   package.json, package-lock.json Root dependency manifest/lockfile. The root manifest declares @google/genai, also declared by the backend.
   .gitignore Excludes environment files, dependencies, build output, and logs.
   vulneralens.zip A packaged archive, not part of the application’s runtime architecture.
   Backend
   backend/schema.sql is the schema definition and incremental, repeatable ALTER TABLE additions. There is no separate migrations directory.
   backend/.env.example lists local database, JWT, target, ZAP, and AI configuration examples. It contains duplicate AI_PROVIDER and ALLOWED_TARGET_HOSTS assignments, so it is not a clean canonical configuration template.
   backend/Dockerfile builds the API image and installs Nmap and Nikto.
   backend/scripts/init-db.js creates the configured database and applies schema.sql; backend/scripts/test-db.js checks MySQL connectivity; backend/scripts/seed-demo.js is present but empty.
   backend/src/server.js validates JWT_SECRET, loads the Express app, and starts the listener.
   backend/src/app.js registers routes, JSON handling, 404 handling, and the final error handler. It also defines GET /api/reports.
   backend/src/config/db.js creates the connection pool and provides the database health check.
   backend/src/middleware/auth.js verifies JWTs and checks roles.
   backend/src/utils/validators.js contains email/ID checks and target-host scope validation.
   backend/src/routes/ contains the API handlers. SQL is embedded in these handlers rather than factored into models.
   backend/src/services/ contains Nmap/DNS, ZAP, Nikto, and AI code.
   Frontend
   frontend/src/main.jsx mounts the React application.
   frontend/src/App.jsx manages login state, navigation, page selection, and administration views.
   frontend/src/api.js adds the stored bearer token to API calls and downloads PDFs.
   frontend/src/components/ contains page-level UI: Login.jsx, Assessments.jsx, AssessmentDetail.jsx, GlobalDashboard.jsx, GlobalFindings.jsx, GlobalReports.jsx, TrafficHistory.jsx, and shared ui.jsx.
   frontend/src/components/Targets.jsx is an older target-registration UI, but App.jsx does not import or display it.
   frontend/src/scans.js is empty in the inspected checkout.
   frontend/src/index.css contains styling; frontend/vite.config.js configures the API proxy; frontend/Dockerfile runs Vite in the container; frontend/index.html is the HTML entry point.
3. Architecture and data flow
4. Application startup
   Local backend startup is npm run dev or npm start in backend/package.json. server.js imports dotenv, exits if the JWT secret is missing/short/default, then imports app.js and listens on the configured port.
   The database pool is created by db.js, but connection happens when a query is made. GET /api/health/db checks it.
   Database initialization is a separate npm run db:init script; the API does not automatically initialize the schema at startup.
   main.jsx mounts App.jsx. Vite proxies /api requests to the configured backend.
5. Login and authentication
   Login.jsx calls POST /api/auth/register when registering, then POST /api/auth/login. It stores the returned JWT and verifies it with GET /api/auth/me.
   auth.js validates registration fields, hashes passwords with bcrypt (12 rounds), and assigns the first registered user the administrator role; later self-registrations become assessors.
   Login verifies the bcrypt hash and returns an HS256 JWT, with an eight-hour default expiry. auth middleware reads Authorization: Bearer …; authorize() enforces role names.
   The frontend stores the JWT in localStorage through api.js. There is no refresh-token flow.
6. Creating an assessment
   Assessments.jsx sends POST /api/assessments.
   The handler in assessments.js validates name, description, and status; in a transaction it finds or creates the configured DVWA target, inserts assessments, then links it in assessment_targets.
   The target is selected from server configuration, not from client-supplied target IDs.
7. Adding or validating a target
   targets.js ensures the configured DVWA URL is in scope and can create/find its database target. GET /api/targets/status checks scope and attempts an HTTP request with a five-second timeout.
   POST /api/targets deliberately returns 403: arbitrary target registration is disabled.
   Existing assessments are linked to the configured target by ensureDvwaTarget(). The target-registration form in Targets.jsx is not mounted and would be rejected by the backend anyway.
8. Running Nmap and DNS scans
   The scan form in AssessmentDetail.jsx posts assessment ID, target ID, and scanner type to POST /api/scans.
   scans.js checks the assessment-target link, authorization flag, assessment archival status, and checkTargetScope(). It inserts a queued scans record and starts the scanner asynchronously in the API process.
   nmapDns.js resolves DNS, invokes Nmap using execFile (not a shell), parses the XML, saves it under backend/evidence/nmap/, writes a DNS finding and one informational finding per open port, and updates scans and tool_runs.
   The output files are local filesystem artifacts; paths and execution metadata are also stored in the database.
9. Running OWASP ZAP
   POST /api/scans dispatches ZAP types to zap.js.
   ZAP configuration comes from environment variables. The service attempts DVWA login, configures a ZAP replacer cookie rule, runs spider and active-scan jobs, polls their status, retrieves alerts, writes JSON evidence to backend/evidence/zap/, and imports alerts into findings.
   The frontend polls scan status and can retrieve tool_runs through GET /api/scans/:id/details.
10. Parsing output and importing findings
    Nmap XML is parsed by parseNmapXml() in nmapDns.js. Open ports become network_service findings; XML is stored as a file, and parsed port results are stored in tool_runs.parsed_results.
    ZAP alerts are mapped to findings in zap.js. Risk maps to info, low, medium, or high; it does not produce critical.
    Nikto output is heuristically parsed in nikto.js; each recognized output line becomes a server_misconfiguration finding.
    No deduplication is implemented: repeated scans can insert repeated findings.
11. Sending findings to AI
    An assessor calls POST /api/findings/:id/analyze, handled in findings.js.
    ai.js builds a sanitized payload, calls the configured provider chain or offline fallback, and returns a structured result. The route stores AI fields on the finding and attempts to add an ai_logs row.
12. Human verification
    The finding review forms in AssessmentDetail.jsx and GlobalFindings.jsx submit POST /api/findings/:id/reviews.
    The route validates decision, remarks, and optional severity, inserts an assessor_reviews row with the JWT user ID, and updates findings.status and optionally findings.severity in a transaction.
13. Dashboard statistics
    The assessment detail page gets counts from GET /api/assessments/:id/dashboard, implemented with live SQL aggregation in assessments.js.
    The global dashboard instead fetches assessments, findings, and scans, then calculates its counts in React in GlobalDashboard.jsx. It polls while scans are queued/running.
14. Generating PDF reports
    GlobalReports.jsx calls GET /api/reports for assessment summaries and uses downloadReport() in api.js.
    The PDF endpoint is GET /api/assessments/:id/report in assessments.js. It queries confirmed, non-archived findings from non-archived scans, builds a PDF in memory with PDFKit, and streams it to the browser.
    The reports table exists but this flow does not insert a row or save the PDF to reports.file_path.
15. Feature-to-code mapping
    Feature Frontend Backend Database / key functions
    Login and registration Login.jsx, api.js auth.js, auth.js middleware users; bcrypt hash/compare, JWT sign/verify
    Assessments Assessments.jsx assessments.js assessments, assessment_targets; create/list/update/archive/restore
    Fixed DVWA target AssessmentDetail.jsx targets.js, validators.js targets, assessment_targets; ensureDvwaTarget(), checkTargetScope()
    Scan orchestration AssessmentDetail.jsx, GlobalDashboard.jsx scans.js scans, tool_runs; scanner dispatch and failure updates
    Nmap and DNS Scan form and execution detail UI nmapDns.js scans, tool_runs, findings; runNmapDnsScan(), parseNmapXml()
    Nikto Scan form and execution detail UI nikto.js scans, tool_runs, findings; runNiktoScan()
    ZAP and traffic history TrafficHistory.jsx zap.js, zapHistory.js scans, tool_runs, findings; JSON evidence file
    Finding creation and review AssessmentDetail.jsx, GlobalFindings.jsx findings.js findings, assessor_reviews
    AI analysis Finding detail UI ai.js, findings.js AI columns on findings; ai_logs
    Dashboards GlobalDashboard.jsx, AssessmentDetail.jsx assessments.js Live queries over assessments, scans, findings
    Reports GlobalReports.jsx, api.js app.js, assessments.js Queries findings/scans; reports table is not used by generation
    Admin and audit App.jsx admin.js users, assessor_reviews, ai_logs
    Archive/restore Assessment list, scan list assessments.js, scans.js archived_at columns; finding archive UI has no matching backend route
16. Database analysis
    The schema is in backend/schema.sql, applied by init-db.js. The project does not define separate ORM models or a migrations framework.

Main tables and relationships
Table Purpose and important fields
users Accounts; unique email, password_hash, role administrator or assessor.
assessments Assessment name, description, status (draft, in_progress, completed, archived), created_by, archive timestamps and prior status.
targets Target URL/type, authorization flag, archive timestamp. In current routes, the configured DVWA target is the supported target.
assessment_targets Join table for the many-to-many assessment/target relationship; composite primary key (assessment_id, target_id).
scans Assessment/target scanner execution, status (queued, running, completed, failed), timestamps, evidence path, errors, progress, and raw output metadata.
tool_runs Per-tool execution record linked to a scan; tool/version/configuration, status, progress, output, parsed results, timing, and errors.
findings Scan observations; title, severity (info, low, medium, high, critical), status (open, confirmed, false_positive, mitigated), evidence, category, source, HTTP details, archive fields, and AI analysis fields.
assessor_reviews Append-only review history linked to a finding and user; decision (confirmed, false_positive, needs_retest, mitigated), remarks, and reviewed_at.
ai_logs AI analysis record linked to finding, with model, user, payload/prompt, response, and timestamp.
reports Report metadata schema (assessment_id, generated_by, file_path, timestamp), but the current PDF endpoint does not insert records here.
Foreign-key chain: assessments reference their creator; scans reference assessment and target; findings reference scan; reviews reference finding and assessor; AI logs reference finding; tool runs reference scan; reports reference assessment and generator. Assessment/target assignment is represented by assessment_targets.

The relationships above are supported by the foreign keys in the schema. ai_logs.user_id is added as a nullable column without a declared foreign key in the inspected schema.

Where database operations happen
Schema creation: init-db.js.
Connection pool and health check: db.js.
Most create/read/update operations: route files under backend/src/routes/.
Scan results and tool execution updates: scanner files under backend/src/services/.
One schema oddity: targets.archived_at is added twice with IF NOT EXISTS. The repeated addition is redundant, but does not create two columns.

6. Backend reference
   API endpoints
   All paths below are under /api. “Auth” describes the route middleware, not resource ownership; all assessors can generally access all assessments.

Method Endpoint Purpose Handler Auth required
GET /health API process health health.js No
GET /health/db Database connectivity health.js No
POST /auth/register Register; first account becomes administrator auth.js No
POST /auth/login Verify password and issue JWT auth.js No
GET /auth/me Fetch current user profile auth.js Yes
GET, POST /assessments List or create assessments assessments.js Administrator or assessor
PUT /assessments/:id Update assessment details/status assessments.js Administrator or assessor
POST /assessments/:id/archive Soft-archive assessment assessments.js Administrator or assessor
POST /assessments/:id/restore Restore assessment assessments.js Administrator or assessor
GET /assessments/:id/dashboard Group findings by severity/category/status assessments.js Administrator or assessor
GET /assessments/:id/report Generate confirmed-findings PDF assessments.js Administrator or assessor
GET /targets Return configured target, optionally filtered by assessment targets.js Administrator or assessor
GET /targets/status Check configured target reachability targets.js Administrator or assessor
POST /targets Explicitly disabled; returns 403 targets.js Authenticated, then rejected
GET, POST /scans List scans or create/start a scan scans.js Administrator or assessor
POST /scans/:id/archive Archive scan scans.js Administrator or assessor
POST /scans/:id/restore Restore scan scans.js Administrator or assessor
GET /scans/:id/details Return scan and tool-run logs scans.js Administrator or assessor
GET, POST /findings List or manually create findings findings.js Administrator or assessor
POST /findings/:id/analyze Run AI analysis findings.js Administrator or assessor
GET, POST /findings/:id/reviews Read or submit review history findings.js Administrator or assessor
GET /admin/users List users admin.js Administrator
GET /admin/audit-log Combine AI and human-review events admin.js Administrator
GET /zap-history Read ZAP HTTP message history zapHistory.js Administrator or assessor
GET /reports Assessment/report summary list app.js Administrator or assessor
There are no user-management write routes, scan cancellation route, or finding archive/restore routes in the inspected backend.

Request handling and safeguards
app.js applies a 100 KB JSON-body limit, mounts routes, returns JSON 404s, and handles malformed/oversized JSON.
validators.js checks positive integer IDs, email format, and allowed target hostnames.
SQL uses parameter placeholders for user-supplied values in the inspected route/service queries.
Auth is role-based, but there is no per-user assessment ownership check. An authenticated assessor can reach other assessments and findings.
Most route errors return safe JSON messages; some handlers log error details server-side. The API has a generic final Express error handler. 7. Frontend reference
There is no React Router dependency. App.jsx implements page selection with React state and browser history/hash updates.
Authentication state is held in React state; the JWT is persisted in browser localStorage by api.js.
The shared api() helper adds the bearer header, JSON-encodes request bodies, parses JSON responses, and throws an Error for non-2xx responses.
downloadReport() separately fetches a PDF blob and triggers a browser download.
Main pages are:
Login/registration: Login.jsx
Global dashboard: GlobalDashboard.jsx
Assessment list/create/archive: Assessments.jsx
Per-assessment scans, findings, review, and reports: AssessmentDetail.jsx
Global findings and review: GlobalFindings.jsx
Global reports: GlobalReports.jsx
ZAP traffic: TrafficHistory.jsx
Admin user/audit views are embedded in App.jsx.
Several components reload data when an operation completes. The dashboard polls every three seconds while a scan appears queued/running. 8. Scanner integrations
Nmap and DNS
POST /api/scans validates the target assignment and allowed hostname, inserts a scans record, then starts runNmapDnsScan().

The service:

Rechecks the target with checkTargetScope().
Marks the scan running and creates tool_runs entries for DNS and Nmap.
Runs dns.lookup(host, { all: true }). DNS lookup errors are caught and treated as an empty result list; they do not themselves fail the scan.
Invokes Nmap with execFile('nmap', args, …), configured as -sV -T4 -p 1-100,<target-port> -oX <file> <hostname>, with a 120-second timeout.
Reads the generated XML file and calls parseNmapXml(), which extracts open ports and service/product/version details.
Saves XML under backend/evidence/nmap/scan-<id>.xml, sets scans.evidence_path, stores parsed port JSON in tool_runs.parsed_results, and inserts informational findings for DNS and each open port.
On errors, marks the scan and active tool runs failed; missing Nmap gets a tailored message.
Difference from README/context: the source command uses the explicit port range 1-100,<target-port>, not --top-ports 100 as the context document describes. The command string written to the initial tool_runs row also does not exactly match the actual command.

OWASP ZAP
runZapScan() performs these steps:

Validates the target scope and creates a tool_runs record.
Requests ZAP’s version endpoint.
Attempts DVWA authentication: GET /login.php, extracts PHPSESSID and an optional user_token, then POSTs configured credentials. It constructs a session cookie and configures a ZAP replacer rule.
Starts the ZAP spider and polls every two seconds, with a three-minute timeout.
Starts active scanning and polls with a ten-minute timeout.
Retrieves alerts for the configured base URL, writes alert JSON to backend/evidence/zap/scan-<id>.json, and inserts one finding per alert.
Stores scan/tool-run status, timing, workflow text, and parsed results. Errors mark both scan and tool run failed.
Implementation caveats: the login helper does not verify that the returned response actually represents a successful login; the service proceeds with a warning only when it fails to obtain a cookie. The cookie replacer is configured at the ZAP API level. ZAP API security/network exposure in Compose is especially important; see section 12.

Nikto
Nikto is an additional scanner not mentioned in the README feature list. nikto.js runs nikto -host <target-url> -nointeractive, with a three-minute timeout. Its parser turns selected + output lines into findings and assigns severity using keyword heuristics. It saves text evidence under backend/evidence/nikto/; missing executable and other errors are recorded as failed scans/tool runs.

9. AI integration
   The AI implementation is in backend/src/services/ai.js; the API entry point and persistence are in findings.js.

Providers: Gemini is implemented with @google/genai; OpenAI-compatible endpoints use fetch (the openai package is declared but not imported in this service); Ollama is supported when explicitly selected. If all enabled providers fail or are unconfigured, an offline rule/template analysis is returned.
Provider order: the configured AI_PROVIDER is tried first; the other enabled key-based provider may be tried next. Ollama is enabled only when explicitly selected. The actual provider/model therefore depends on environment settings—not solely on the Gemini default.
Input: title, URL, description, evidence summary, source, category, HTTP method, parameter, payload, request/response evidence, references, and current severity.
Redaction: sanitize() applies regexes for authorization/cookie headers, bearer strings, JWT-like strings, common credential/token key-value forms, email addresses, and long token-like strings; each field is truncated to 1,500 characters. This reduces exposure but is not a guarantee that every secret is removed.
Prompt/response: the system prompt asks for JSON containing explanation, root cause, triggered fields, affected location, reproduction steps, severity, confidence, and remediation. parseResult() parses and bounds fields, validates severity, and normalizes confidence.
Retries/failures: Gemini retries selected 429/503 errors. Provider errors are collected; if none succeeds, localFallbackAnalysis() returns a result labeled offline-template. Invalid JSON or severity causes that provider attempt to fail and allows the chain/fallback to proceed.
Persistence: the route writes AI explanation, root cause, affected location, triggered fields, reproduction steps, severity suggestion, confidence, remediation, model, and analysis timestamp to findings. It then tries to record the sanitized payload and response in ai_logs. AI-log insertion failure is only a warning; the analysis remains saved. AI never changes the human verification status or recorded finding severity.
The frontend labels offline output distinctly in AssessmentDetail.jsx.

10. Finding lifecycle and verification

Findings are inserted by scanner services or POST /api/findings for manual entry. Scanner-created findings default to status open.
No duplicate suppression is present.
AI fields are attached to the finding row; analysis is advisory.
Reviews are appended to assessor_reviews with assessor_id from the JWT, decision, remarks, and database-generated timestamp.
The database finding-status enum has no needs_retest. The route stores that decision in the review history but maps the finding’s current status back to open.
Review decisions allowed: confirmed, false_positive, needs_retest, mitigated. Finding status values are open, confirmed, false_positive, mitigated.
The route requires remarks and optionally accepts a severity change. Review submission and finding-status update occur in one transaction.
Role middleware prevents unauthenticated users and non-assessor roles, but it does not enforce per-assessment ownership. Both administrator and assessor can review findings across the workspace. 11. Dashboard and reporting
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
