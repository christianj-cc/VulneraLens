# VulneraLens — Project Context

## Done Features
- **Database Schema (`backend/schema.sql`)**: MySQL/MariaDB schema with `users`, `assessments`, `targets`, `scans` (`evidence_path`, `error_message`), `findings` (`category`, `ai_explanation`, `ai_severity`, `ai_confidence`, `ai_remediation`), `assessor_reviews`, `ai_logs`, and `reports`.
- **Scope Enforcement (`backend/src/utils/validators.js`)**: `checkTargetScope` blocks any target outside `ALLOWED_TARGET_HOSTS` (`localhost,127.0.0.1` by default; `dvwa` in Docker).
- **Nmap + DNS Scanner (`backend/src/services/nmapDns.js`)**: Non-destructive `nmap -sV -T4 --top-ports 100` + DNS lookup on in-scope targets, saves XML evidence to `backend/evidence/nmap/`, parses open ports/services into `findings`.
- **OWASP ZAP Scanner (`backend/src/services/zap.js`)**: Authenticates to DVWA (`/login.php`), injects session cookie via ZAP replacer, runs spider + active scan, saves JSON alerts to `backend/evidence/zap/`, and imports findings.
- **Gemini AI Assistant (`backend/src/services/ai.js`, `backend/src/routes/findings.js`)**: Redacts passwords/tokens/cookies/JWTs/keys before sending, generates plain-language explanation, suggested severity, confidence, and remediation, and logs redacted prompts + responses to `ai_logs`.
- **Verification Workflow (`backend/src/routes/findings.js`)**: Assessor reviews findings (`confirmed`, `false_positive`, `needs_retest`, `mitigated`), can edit severity and add remarks, with assessor ID and timestamp logged in `assessor_reviews`.
- **Dashboard & PDF Report (`backend/src/routes/assessments.js`, `frontend/src/components/AssessmentDetail.jsx`)**: DB-driven counts by severity, category, and status; flat table UI; `GET /api/assessments/:id/report` streams a PDF containing only confirmed findings.
- **Docker Compose (`docker-compose.yml`)**: Orchestrates MariaDB (`3306`), DVWA (`localhost:8080`), OWASP ZAP (`8090`), Backend (`5050`), and Frontend (`5173`).

## Commands
- Initialize DB: `cd backend && npm run db:init`
- Test DB: `cd backend && npm run db:test`
- Run Backend: `cd backend && npm run dev`
- Run Frontend: `cd frontend && npm run dev`
- Run Full Stack (Docker): `docker compose up --build`

## Limitations
- Nmap requires the `nmap` binary installed on the host (included in `backend/Dockerfile` for Docker runs).
- OWASP ZAP scans require ZAP running on `ZAP_API_URL` (`http://127.0.0.1:8090` locally or `http://zap:8090` in Docker).
- Gemini AI analysis requires a valid `GEMINI_API_KEY` in `backend/.env` or environment.
