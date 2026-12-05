# VulneraLens

### AI-Assisted Web Application Security Assessment Platform

VulneraLens is a web-based security assessment platform that integrates reconnaissance and vulnerability scanning tools with AI-assisted analysis and a human verification workflow. It produces evidence-backed security assessment reports for authorized web applications.

---

## Features

- **Database Management:** MySQL/MariaDB schema storing users, assessments, targets, scans, findings, assessor reviews, and AI logs.
- **Scope Enforcement:** `checkTargetScope` restricts scanning to authorized targets (`localhost`, `127.0.0.1`, and `dvwa`).
- **Nmap + DNS Scanner:** Performs non-destructive port scanning and DNS lookups. Saves XML evidence and parses discovered ports and services into findings.
- **OWASP ZAP Scanner:** Supports DVWA authentication, spidering, and active scanning. Saves JSON alerts and imports findings.
- **Nikto Scanner:** Performs web server vulnerability checks.
- **AI Assistant:** Redacts sensitive information before sending data to the configured AI provider. Generates plain-language explanations, suggested severity, confidence, and remediation guidance.
- **Finding Verification:** Allows assessors to confirm, reject, or mark findings as needing retesting, with timestamps and IDs recorded.
- **Dashboard:** Displays database-driven assessment and finding statistics, including severity and category breakdowns.
- **PDF Reports:** Generates assessment reports containing confirmed findings.
- **Evidence Management:** Stores scan outputs and supporting evidence for assessment and review.
- **User Management (Admin Only):** Administrators create accounts, change roles, and deactivate users. Self-registration is disabled.

---

## Technology Stack

| Component        | Technology                |
| ---------------- | ------------------------- |
| Frontend         | React, Vite, Tailwind CSS |
| Backend          | Node.js, Express          |
| Database         | MySQL/MariaDB             |
| Security Tools   | Nmap, OWASP ZAP, Nikto    |
| Containerization | Docker and Docker Compose |
| AI Integration   | Configured AI provider    |

---

# Setup and Installation

## Prerequisites

Install the following applications:

- [Visual Studio Code](https://code.visualstudio.com/)
- [Node.js and npm](https://nodejs.org/)
- [XAMPP](https://www.apachefriends.org/)
- [Docker Desktop](https://www.docker.com/products/docker-desktop/)
- [Nmap](https://nmap.org/download.html)
- [Git](https://git-scm.com/)

Clone the repository and open the project folder in VS Code.

## 1. Install Dependencies

Open a terminal in the project root directory.

**Install backend dependencies:**

```powershell
cd backend
npm install
```

**Install frontend dependencies:**

```powershell
cd ../frontend
npm install
```

Return to the project root when finished:

```powershell
cd ..
```

## 2. Configure Environment Variables

Check the backend environment configuration.

If a `.env` file has not been provided, create one using `.env.example` as a reference:

```powershell
cd backend
copy .env.example .env
```

Open `backend/.env` and configure the following variables:

| Environment Variable         | Description                                                                                                        |
| ---------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| `DB_HOST`, `DB_PORT`         | MySQL connection host and port                                                                                     |
| `DB_NAME`                    | Database name (default: `vulneralens_db`)                                                                          |
| `DB_USER`, `DB_PASSWORD`     | Database credentials (XAMPP defaults: `root` and empty password)                                                   |
| `JWT_SECRET`                 | Long, random secret string. The backend refuses to start if missing, too short, or set to the default placeholder. |
| `ADMIN_NAME`                 | Initial administrator's name                                                                                       |
| `ADMIN_EMAIL`                | Initial administrator's email                                                                                      |
| `ADMIN_PASSWORD`             | Initial administrator's password (8–72 characters)                                                                 |
| `DVWA_TARGET_URL`            | Authorized DVWA target URL                                                                                         |
| `DVWA_USER`, `DVWA_PASSWORD` | DVWA login credentials                                                                                             |
| `DVWA_SECURITY`              | DVWA security level                                                                                                |
| `ZAP_API_URL`                | ZAP API endpoint (default: `http://127.0.0.1:8090`)                                                                |
| `ZAP_API_KEY`                | ZAP API key, if configured                                                                                         |
| `AI_PROVIDER`                | Selected AI provider                                                                                               |
| Provider-specific keys       | API credentials and configuration for the selected AI provider                                                     |

**Database defaults:**

```env
DB_HOST=127.0.0.1
DB_PORT=3306
DB_NAME=vulneralens_db
DB_USER=root
DB_PASSWORD=
```

**Important:**

- `JWT_SECRET` must be a secure random string.
- `ADMIN_PASSWORD` must be 8–72 characters.
- Only `localhost`, `127.0.0.1`, and `dvwa` hosts are accepted by target scope checks.
- Refer to `.env.example` for AI provider configuration.
- Never commit your `.env` file or actual API keys to GitHub.

## 3. Initialize the Database

Start MySQL through XAMPP first.

For a new local database setup, run:

```powershell
cd backend
npm run db:init
```

This creates the configured database if it does not exist and applies `schema.sql`.

The initialization script is idempotent. It is safe to re-run and also applies new `ALTER TABLE` additions to an existing schema.

**Test the database connection:**

```powershell
npm run db:test
```

## 4. Seed the First Administrator

Self-registration is disabled. The first administrator must be created using the seed script.

In `backend/.env`, configure:

```env
ADMIN_NAME=Your Name
ADMIN_EMAIL=admin@example.com
ADMIN_PASSWORD=YourSecurePassword
```

The administrator password must contain 8–72 characters.

Run:

```powershell
cd backend
npm run db:seed
```

Expected output:

```text
OK: administrator "<ADMIN_EMAIL>" created (user #1).
```

The seed script is idempotent. If any user already exists, it prints:

```text
SKIP: N user(s) already exist
```

It will not create another administrator when users are already present.

Once the first administrator exists:

1. Sign in using the administrator account.
2. Navigate to **Administration → Users**.
3. Click **+ Add assessor** to create additional accounts.
4. Relay each new account's initial password to its user through a separate secure channel.

---

# Starting VulneraLens

Our current development workflow uses:

- **XAMPP:** MySQL database.
- **Docker:** DVWA and OWASP ZAP.
- **VS Code / Windows:** Backend and frontend development servers.

Follow these steps whenever you want to run VulneraLens.

## Step 1. Start XAMPP MySQL

1. Open XAMPP Control Panel.
2. Click **Start** beside MySQL.
3. Confirm that MySQL is running on port `3306`.

## Step 2. Start Docker Desktop

1. Open Docker Desktop.
2. Wait until Docker has finished starting.
3. Confirm that Docker is running.

## Step 3. Start DVWA and OWASP ZAP

Open VS Code and navigate to the project root directory.

In **Terminal 1**, run:

```powershell
docker compose up -d dvwa zap
```

This starts the required Docker services without starting the Docker database, backend, or frontend containers.

## Step 4. Start the Backend

In Terminal 1, run:

```powershell
cd backend
npm run dev
```

Wait until the terminal displays:

```text
VulneraLens API listening on http://127.0.0.1:5050
```

Keep this terminal running.

## Step 5. Start the Frontend

1. Open another terminal by clicking the **+** icon in the VS Code terminal panel.
2. Run:

```powershell
cd frontend
npm run dev
```

3. Wait for Vite to display its local development address.

Keep this terminal running as well.

## Step 6. Open VulneraLens

Open your browser and navigate to:

**http://localhost:5173**

Sign in using your administrator or assessor account credentials.

VulneraLens should now be ready to use.

---

# Shutting Down VulneraLens

When you are finished working, follow these steps to safely stop the application.

## Step 1. Stop the Backend

Go to the terminal running the backend and press:

```text
Ctrl + C
```

## Step 2. Stop the Frontend

Go to the terminal running the frontend and press:

```text
Ctrl + C
```

## Step 3. Stop DVWA and OWASP ZAP

Open a terminal in the project root directory.

If your terminal is inside `backend` or `frontend`, return to the root first:

```powershell
cd ..
```

Then run:

```powershell
docker compose stop dvwa zap
```

This stops the containers without deleting them or their persistent data.

## Step 4. Stop MySQL

1. Open XAMPP Control Panel.
2. Click **Stop** beside MySQL.
3. Confirm that MySQL is no longer running.

## Step 5. Quit Docker Desktop

1. Find the Docker icon in the Windows system tray.
2. Right-click the Docker icon.
3. Select **Quit Docker Desktop**.
4. Wait for Docker Desktop to close.

## Step 6. Close Applications

Once everything has stopped:

- Close VS Code.
- Close any remaining project terminals.
- Shut down your computer or laptop.

---

# Saving and Pushing Changes to GitHub

Before finishing your work, you can upload your latest committed changes to your GitHub repository.

Open a new VS Code terminal and make sure you are in the project root:

```powershell
cd C:\xampp\htdocs\VulneraLens
```

## Step 1. Check Your Changes

```powershell
git status
```

Review the files that have been modified, added, or deleted.

## Step 2. Stage Your Changes

```powershell
git add -A
```

This stages your project changes for committing.

## Step 3. Commit Your Changes

```powershell
git commit -m "Describe your changes"
```

Replace the message with a short description of what you implemented or fixed.

Example:

```powershell
git commit -m "Improve assessment interface and scanner workflow"
```

## Step 4. Push to GitHub

```powershell
git push
```

Wait for Git to finish uploading your changes.

**Important:**

Do not commit:

- `.env` files containing credentials or API keys.
- Database backup files.
- Generated scan evidence or reports that are excluded by the project's `.gitignore`.

A successful `git push` uploads committed code to GitHub. It does not back up your local MySQL database.

---

# Important Notes

## Docker Compose

For the current local development workflow, use:

```powershell
docker compose up -d dvwa zap
```

Do not use `docker compose up -d` as your normal startup command.

That command starts every service defined in Docker Compose, including the database, backend, and frontend containers that we currently run separately through XAMPP and Windows.

## Preserving Data

Use:

```powershell
docker compose stop dvwa zap
```

Avoid using:

```powershell
docker compose down -v
```

The `-v` option can remove persistent Docker volumes and delete stored data.

Do not delete the XAMPP `data` folder or recreate the database to resolve ordinary connection problems.

## User Accounts and Access

- Self-registration is disabled.
- All accounts are created by an administrator through **Administration → Users**.
- The first administrator must be created using `npm run db:seed`.
- If the `users` table is empty and no administrator has been seeded, nobody can sign in.

**User roles:**

| Role          | Permissions                                                                                                 |
| ------------- | ----------------------------------------------------------------------------------------------------------- |
| Administrator | Can create assessments, run scans, review findings, export reports, manage users, and access the audit log. |
| Assessor      | Can create assessments, run scans, review findings, and export reports.                                     |

Additional access rules:

- Deactivated accounts are rejected on their next API request, even if they hold a valid JWT.
- The last active administrator cannot be deactivated or demoted.

## Application Addresses

| Component            | Address               |
| -------------------- | --------------------- |
| VulneraLens Frontend | http://localhost:5173 |
| Backend API          | http://127.0.0.1:5050 |
| DVWA Testing Target  | http://127.0.0.1:8080 |
| OWASP ZAP API        | http://127.0.0.1:8090 |

---

# Quick Command Reference

| Task                               | Command                          |
| ---------------------------------- | -------------------------------- |
| Start DVWA and ZAP                 | `docker compose up -d dvwa zap`  |
| Start Backend                      | `cd backend` → `npm run dev`     |
| Start Frontend                     | `cd frontend` → `npm run dev`    |
| Stop Backend / Frontend            | `Ctrl + C` in each terminal      |
| Stop DVWA and ZAP                  | `docker compose stop dvwa zap`   |
| Restart stopped containers         | `docker compose start dvwa zap`  |
| Initialize database / apply schema | `cd backend` → `npm run db:init` |
| Seed first administrator           | `cd backend` → `npm run db:seed` |
| Test database connection           | `cd backend` → `npm run db:test` |
| Check Git changes                  | `git status`                     |
| Stage changes                      | `git add -A`                     |
| Commit changes                     | `git commit -m "Your message"`   |
| Push changes                       | `git push`                       |

---

## Security Reminder

Always use VulneraLens only against authorized testing targets.

The platform's scope enforcement is designed to restrict scanning to approved targets. Never use the scanners against systems without proper authorization.
