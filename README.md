# VulneraLens: AI-Assisted Web Application Security Assessment Platform

VulneraLens is a web-based security assessment platform that integrates reconnaissance and vulnerability scanning tools with AI-assisted analysis and a human verification workflow. It produces evidence-backed security assessment reports for authorized web applications.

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

## Technology Stack

- **Frontend:** React, Vite, Tailwind CSS
- **Backend:** Node.js, Express
- **Database:** MySQL/MariaDB
- **Security Tools:** Nmap, OWASP ZAP, Nikto
- **Containerization:** Docker and Docker Compose
- **AI Integration:** Configured AI provider

---

# Setup and Installation

## Prerequisites

Install the following applications:

- [Visual Studio Code](https://code.visualstudio.com/)
- [Node.js and npm](https://nodejs.org/)
- [XAMPP](https://www.apachefriends.org/)
- [Docker Desktop](https://www.docker.com/products/docker-desktop/)
- [Nmap](https://nmap.org/download.html)
- Git

Clone the repository and open the project folder in VS Code.

## 1. Install Dependencies

Open a terminal in the project root directory.

Install backend dependencies:

```powershell
cd backend
npm install
```

Install frontend dependencies:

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

Configure the necessary database credentials, AI provider settings, and other environment variables.

**Important:** Never commit your `.env` file or actual API keys to GitHub.

## 3. Initialize the Database

Start MySQL through XAMPP first.

For a new local database setup, run:

```powershell
cd backend
npm run db:init
```

To test the database connection:

```powershell
npm run db:test
```

Database initialization is generally a one-time setup step. Do not repeatedly initialize an existing database without checking what the script does, as it may affect existing data.

---

# Starting VulneraLens

Our current development workflow uses XAMPP for MySQL, Docker for DVWA and OWASP ZAP, and local Node.js development servers for the backend and frontend.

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

In Terminal 1, run:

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

Open another terminal by clicking the **+** icon in the VS Code terminal panel.

Run:

```powershell
cd frontend
npm run dev
```

Wait for Vite to display its local development address.

## Step 6. Open VulneraLens

Open your browser and navigate to:

**http://localhost:5173**

Sign in using your account credentials.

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

You can now close VS Code and Docker Desktop and shut down your computer.

---

# Important Notes

### Docker Compose

For the current local development workflow, use:

```powershell
docker compose up -d dvwa zap
```

Do not use `docker compose up -d` as your normal startup command. That starts every service defined in Docker Compose, including services that we currently run locally through Windows and XAMPP.

### Preserving Data

Use:

```powershell
docker compose stop dvwa zap
```

Avoid using:

```powershell
docker compose down -v
```

The `-v` option can remove persistent Docker volumes and delete stored data.

### Application Addresses

| Component | Address |
|---|---|
| VulneraLens Frontend | http://localhost:5173 |
| Backend API | http://127.0.0.1:5050 |
| DVWA Testing Target | http://127.0.0.1:8080 |
| OWASP ZAP API | http://127.0.0.1:8090 |

---

# Quick Command Reference

| Task | Command |
|---|---|
| Start DVWA and ZAP | `docker compose up -d dvwa zap` |
| Start Backend | `cd backend` → `npm run dev` |
| Start Frontend | `cd frontend` → `npm run dev` |
| Stop Backend/Frontend | `Ctrl + C` in each terminal |
| Stop DVWA and ZAP | `docker compose stop dvwa zap` |
| Restart stopped containers | `docker compose start dvwa zap` |
| Test Database Connection | `cd backend` → `npm run db:test` |

**Reminder:** Always use VulneraLens only against authorized testing targets. The platform's scope enforcement is intended to prevent unauthorized scanning.
