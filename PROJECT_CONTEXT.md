# VulneraLens — Project Context

## Implemented Features
- **Database Schema (`backend/schema.sql`)**: MariaDB/MySQL schema with `users`, `assessments`, `targets`, `assessment_targets`, `scans`, `tool_runs`, `findings` (`category`, `ai_classification`, `ai_explanation`, `ai_root_cause`, `ai_triggered_fields`, `ai_affected_location`, `ai_reproduction_steps`, `ai_severity`, `ai_confidence`, `ai_remediation`), `assessor_reviews`, `ai_logs`, `audit_logs`, and `reports`.
- **Scope Enforcement (`backend/src/utils/validators.js`, `backend/src/routes/targets.js`)**: `checkTargetScope` blocks any target outside `ALLOWED_TARGET_HOSTS` (`localhost,127.0.0.1,dvwa` by default). Arbitrary `POST /api/targets` registration is disabled (`403`) and logged; `GET /api/targets/status` checks live DVWA reachability.
- **Nmap + DNS Scanner (`backend/src/services/nmapDns.js`)**: Non-destructive `nmap -sV -T4 -p 1-100,<port>` + Node `dns.lookup` on in-scope targets, saves XML evidence to `backend/evidence/nmap/`, and imports DNS/open-port findings.
- **OWASP ZAP Scanner (`backend/src/services/zap.js`)**: Authenticates to DVWA (`/login.php`, with `/setup.php` auto-init fallback), injects session cookies via ZAP replacer, excludes `/logout.php` and `/setup.php`, runs a bounded spider and throttled `VulneraLens-DVWA` active scan policy (disabling browser-launching `40026` DOM XSS, `10104` User Agent Fuzzer, and non-MySQL time-based SQLi rules), deduplicates alert instances, fetches redacted sample request/response messages, and saves raw JSON alerts to `backend/evidence/zap/`.
- **Nikto Scanner (`backend/src/services/nikto.js`, `backend/nikto.Dockerfile`)**: Uses local `nikto` when available or runs an ephemeral `vulneralens-nikto:local` Docker container on `vulneralens_default`, strips `[code]` prefixes to resolve exact DVWA paths, saves text evidence to `backend/evidence/nikto/`, and imports `server_misconfiguration` findings.
- **Sequential All-Tools Pipeline & Scan Lifecycle (`backend/src/services/allScans.js`, `backend/src/routes/scans.js`, `backend/src/server.js`)**: `scanner_type: "all"` executes Nmap + DNS, Nikto, and OWASP ZAP sequentially under one scan record (`tool_runs` timeline steps 1–4); supports `POST /api/scans/:id/cancel`, soft-archival/restore, and startup reconciliation for interrupted scans.
- **AI Triage Assistant (`backend/src/services/ai.js`, `backend/src/routes/findings.js`)**: Redacts sensitive headers/tokens/cookies/JWTs/passwords/emails before calling the provider chain (OpenAI-compatible/Groq, Gemini with `gemini-3.5-flash-lite` fallback, or Ollama) with an offline template fallback. Produces classification, plain-language explanation, root cause, triggered fields, affected location, reproduction steps, suggested severity, confidence, and remediation, logged in `ai_logs`.
- **Verification Workflow & Walkthroughs (`backend/src/routes/findings.js`, `frontend/src/components/FindingPanels.jsx`)**: Assessors can add manual in-scope findings, inspect evidence-led reproduction walkthroughs, archive/restore findings, and record decisions (`confirmed`, `false_positive`, `needs_retest`, `mitigated`) with remarks and optional severity changes in `assessor_reviews`.
- **Audit Logging & Security (`backend/src/utils/audit.js`, `backend/src/routes/admin.js`, `backend/src/app.js`)**: `audit_logs` records sign-ins (including failed attempts), sign-outs, registrations, blocked target attempts, assessment lifecycle actions, scan lifecycle events, manual findings, AI analyses, human verifications, and PDF exports. Security headers, restricted CORS, and auth rate limiting are enabled.
- **Dashboards, Traffic History & PDF Reports (`backend/src/routes/assessments.js`, `backend/src/routes/zapHistory.js`, `frontend/src/components/`)**: Active-only dashboard counts, redacted ZAP HTTP traffic history, Targets & Scope view, expandable finding tables in both Global and Assessment views, and PDF exports (`GET /api/assessments/:id/report`) containing confirmed findings, target scope, scan/tool summaries, AI triage, assessor review notes, and `reports` table persistence.

## Commands
- Initialize DB: `cd backend && npm run db:init`
- Test DB: `cd backend && npm run db:test`
- Start Docker Lab Services (DVWA + ZAP): `docker compose up -d dvwa zap`
- Build Nikto Runner Image (when needed): `docker compose --profile tools build nikto`
- Run Backend (Windows): `cd backend && npm run dev`
- Run Frontend (Windows): `cd frontend && npm run dev`

## Operational Notes
- In the hybrid Windows + Docker setup, only `dvwa` and `zap` run persistently via Docker Compose while `backend` and `frontend` run on Windows against local MySQL/MariaDB (`127.0.0.1:3306`).
- Live AI analysis uses the configured key/provider in `backend/.env` (`OPENAI_BASE_URL` / `GEMINI_API_KEY`); if no provider is reachable, the UI labels results as `Offline template`.
