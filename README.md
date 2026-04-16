<div align="center">

```
 ██████╗██╗██████╗ ██╗  ██╗███████╗██████╗    ██╗    ██╗ █████╗ ████████╗ ██████╗██╗  ██╗
██╔════╝██║██╔══██╗██║  ██║██╔════╝██╔══██╗   ██║    ██║██╔══██╗╚══██╔══╝██╔════╝██║  ██║
██║     ██║██████╔╝███████║█████╗  ██████╔╝   ██║ █╗ ██║███████║   ██║   ██║     ███████║
██║     ██║██╔═══╝ ██╔══██║██╔══╝  ██╔══██╗   ██║███╗██║██╔══██║   ██║   ██║     ██╔══██║
╚██████╗██║██║     ██║  ██║███████╗██║  ██║   ╚███╔███╔╝██║  ██║   ██║   ╚██████╗██║  ██║
 ╚═════╝╚═╝╚═╝     ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝    ╚══╝╚══╝ ╚═╝  ╚═╝   ╚═╝    ╚═════╝╚═╝  ╚═╝
```

### 🛡️ AI-Powered Log Analyzer & Threat Detection System
**A lightweight, local-first SIEM (Security Information and Event Management) platform**

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![Flask](https://img.shields.io/badge/Flask-3.0%2B-black?style=for-the-badge&logo=flask&logoColor=white)](https://flask.palletsprojects.com)
[![SQLite](https://img.shields.io/badge/SQLite-003B57?style=for-the-badge&logo=sqlite&logoColor=white)](https://sqlite.org)
[![JavaScript](https://img.shields.io/badge/JavaScript-ES6%2B-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black)](https://developer.mozilla.org/en-US/docs/Web/JavaScript)
[![License: MIT](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](LICENSE)

</div>

---

## 📌 What is CipherWatch?

**CipherWatch** is a self-hosted, browser-based SIEM (Security Information & Event Management) tool designed for security analysts, developers, and students who want to analyze log files for cyber threats — without sending data to any cloud service.

It ingests log files of **any size**, parses them intelligently across multiple formats, runs them through a **rule-based threat detection engine** covering the OWASP Top 10, and presents everything in a sleek SOC-style dark dashboard — **entirely on your local machine**.

> 💡 Think: Splunk or Elastic SIEM — but lightweight, free, and runs offline.

---

## ✨ Features at a Glance

| Feature | Details |
|---|---|
| 📁 **Universal Log Ingestion** | Upload `.log`, `.txt`, `.gz`, `.zip` — any size, no limits |
| 🔍 **Multi-Format Parser** | Apache, Nginx, SSH auth logs, Zeek/Bro network captures, and generic fallback |
| 🧠 **Threat Detection Engine** | 10 detection rules covering OWASP Top 10 attack patterns |
| 📊 **SOC Dashboard** | Real-time stats, threat timeline, severity distribution, top offending IPs |
| 🚨 **Threat Intelligence Panel** | Filterable, paginated threat table with drill-down modal |
| 🌐 **IP Reputation Tracking** | Tracks per-IP threat frequency across all uploaded files |
| 📤 **Full CSV Export** | Download all detected threats as CSV for external SIEM integration |
| 🔐 **Session Authentication** | bcrypt-hashed passwords, Flask-Login session management |
| ⚡ **Non-Blocking Processing** | Files parsed in background threads — UI never freezes |

---

## 🗂️ Project Structure

```
CipherWatch/
│
├── 📂 backend/                    # Flask REST API
│   ├── app.py                     # Application factory (blueprints, CORS, error handling)
│   ├── config.py                  # Environment-based configuration
│   ├── models.py                  # SQLAlchemy ORM models
│   ├── parser.py                  # Universal log parser (Apache, Nginx, SSH, Zeek, generic)
│   ├── detector.py                # Rule-based threat detection engine
│   ├── requirements.txt           # Python dependencies
│   ├── 📂 routes/
│   │   ├── auth.py                # /api/auth — register, login, logout, me
│   │   ├── logs.py                # /api/logs — upload, list, get, delete, raw viewer
│   │   ├── threats.py             # /api/threats — list, get, review, false-positive, export
│   │   └── dashboard.py           # /api/dashboard — stats, timeline, severity, top-IPs
│   ├── 📂 sample_logs/            # Ready-to-upload test log files
│   │   ├── apache_access.log      # Apache combined log format samples
│   │   ├── nginx_access.log       # Nginx access log samples
│   │   └── ssh_auth.log           # SSH authentication failure samples
│   ├── 📂 uploads/                # Uploaded files (auto-created, UUID-renamed)
│   └── 📂 instance/               # SQLite database (auto-created)
│
├── 📂 frontend/                   # Vanilla HTML/CSS/JS UI
│   ├── index.html                 # Login page (matrix rain animation)
│   ├── dashboard.html             # SOC overview dashboard
│   ├── logs.html                  # Log file management & upload
│   ├── threats.html               # Threat intelligence panel
│   ├── reports.html               # CSV export & preview
│   ├── 📂 css/
│   │   ├── main.css               # Global design tokens & base styles
│   │   └── dashboard.css          # Component styles (cards, tables, badges, modals)
│   └── 📂 js/
│       ├── api.js                 # Centralized fetch wrapper
│       ├── auth.js                # Auth guard, login, logout helpers
│       ├── dashboard.js           # Chart.js charts, stat cards
│       ├── logs.js                # Drag-drop upload, file table, raw log viewer
│       ├── threats.js             # Threat table, filters, pagination, modals
│       └── reports.js             # CSV preview & full backend export
│
├── run.py                         # Flask app entry point
├── serve_frontend.py              # Local Python HTTP server for frontend (port 3000)
├── setup_db.py                    # One-time database & default user setup
├── generate_logs.py               # Sample log generator script
├── start_backend.bat              # Windows: start backend with one click
├── start_frontend.bat             # Windows: start frontend server with one click
└── .env                           # Environment configuration (never commit this)
```

---

## 🧠 Threat Detection Engine

CipherWatch's `detector.py` runs every parsed log line through **10 detection rules** in real time:

| # | Threat Type | Severity | Detection Logic |
|---|---|---|---|
| 1 | **Brute Force** | 🔴 Critical | ≥ 5 HTTP 401/403 responses from same IP within 60 seconds |
| 2 | **SQL Injection** | 🟠 High | OWASP SQLi patterns in URL/payload (`UNION SELECT`, `DROP TABLE`, `xp_cmdshell`, etc.) |
| 3 | **XSS** | 🟠 High | Cross-Site Scripting payloads (`<script>`, `onerror=`, `document.cookie`, etc.) |
| 4 | **Directory Traversal** | 🟠 High | Path traversal sequences (`../`, `%2e%2e`, `/etc/passwd`, `boot.ini`) |
| 5 | **Port/Endpoint Scan** | 🟡 Medium | ≥ 10 distinct 404 endpoints from same IP within 30 seconds |
| 6 | **DDoS Pattern** | 🔴 Critical | ≥ 1000 requests from same IP in 10 seconds (High at ≥ 500) |
| 7 | **Suspicious User-Agent** | 🟡 Medium | Known attack tool signatures (`sqlmap`, `nikto`, `hydra`, `metasploit`, etc.) |
| 8 | **SSH Brute Force** | 🔴 Critical | ≥ 3 SSH `Failed password` events targeting the same user from same IP |
| 9 | **Privilege Escalation** | 🟠 High | Privilege keywords in system logs (`sudo`, `chmod 777`, `chown root`, etc.) |
| 10 | **Abnormal HTTP Method** | 🔵 Low | Unusual methods: `TRACE`, `TRACK`, `CONNECT`, `DELETE`, `PUT` |

---

## 📋 Supported Log Formats

The parser auto-detects the format of every uploaded file:

| Format | Auto-Detected By | Fields Extracted |
|---|---|---|
| **Apache / Nginx Combined** | CLF pattern regex | IP, timestamp, method, endpoint, status, user-agent |
| **SSH Auth Log** | `sshd` keyword | IP, username, timestamp, outcome |
| **Zeek / Bro Network Logs** | Epoch float timestamp | Source IP, dest IP, protocol, service, timestamp |
| **Generic / Unknown** | IPv4 regex fallback | IP (first found), timestamp (now as fallback), raw line |
| **Compressed `.gz`** | File extension | Auto-decompressed, then parsed line-by-line |
| **Zipped `.zip`** | File extension | First file inside ZIP auto-extracted and parsed |

---

## 🔌 REST API Reference

All endpoints require an active login session except `/api/auth/register` and `/api/auth/login`.

### 🔐 Authentication — `/api/auth`

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/auth/register` | Create a new analyst account |
| `POST` | `/api/auth/login` | Login and create session |
| `POST` | `/api/auth/logout` | Destroy session |
| `GET` | `/api/auth/me` | Get current user info |

### 📁 Log Files — `/api/logs`

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/logs/upload` | Upload a log file (multipart/form-data) |
| `GET` | `/api/logs` | List all uploaded log files |
| `GET` | `/api/logs/<id>` | Get metadata for a specific log file |
| `DELETE` | `/api/logs/<id>` | Delete a log file and all its associated threats |
| `GET` | `/api/logs/<id>/raw?page=N` | Paginated raw line viewer (100 lines/page) |

### 🚨 Threats — `/api/threats`

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/threats` | List threats (filter: `severity`, `type`, `ip`, `log_file_id`) |
| `GET` | `/api/threats/<id>` | Full detail of a single threat |
| `PATCH` | `/api/threats/<id>/review` | Mark a threat as reviewed |
| `PATCH` | `/api/threats/<id>/false-positive` | Flag a threat as a false positive |
| `GET` | `/api/threats/export` | Download ALL threats as a `.csv` file |

### 📊 Dashboard — `/api/dashboard`

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/dashboard/stats` | Summary counts (logs, threats, critical, IPs) |
| `GET` | `/api/dashboard/timeline` | Threats grouped by date (last 30 days) |
| `GET` | `/api/dashboard/severity-dist` | Threat counts by severity level |
| `GET` | `/api/dashboard/top-ips` | Top 5 most flagged IP addresses |
| `GET` | `/api/dashboard/by-type` | Threat counts grouped by type |

---

## 🚀 Getting Started

### Prerequisites

- Python **3.10+**
- `pip` package manager
- A modern browser (Chrome, Firefox, Edge)

### 1. Clone the Repository

```bash
git clone https://github.com/your-username/cipherwatch.git
cd cipherwatch
```

### 2. Set Up the Python Virtual Environment

```bash
# Create virtual environment
python -m venv venv

# Activate it
# Windows:
venv\Scripts\activate
# macOS/Linux:
source venv/bin/activate

# Install dependencies
pip install -r backend/requirements.txt
```

### 3. Configure Environment

The `.env` file is pre-configured for local development. Review and update as needed:

```env
SECRET_KEY=your-secret-key-here          # Change for production!
DATABASE_URL=sqlite:///instance/cipherwatch.db
FLASK_ENV=development
ALLOWED_ORIGINS=http://localhost:3000,http://127.0.0.1:5500
```

> ⚠️ **Never commit your `.env` file to version control.** Add it to `.gitignore`.

### 4. Initialize the Database & Create Admin User

```bash
python setup_db.py
```

This creates the SQLite database and a default admin account. Note the credentials printed to the terminal.

### 5. Start the Application

**Option A — Windows (one-click):**
```
Double-click: start_backend.bat    → starts API on http://localhost:5000
Double-click: start_frontend.bat   → starts UI  on http://localhost:3000
```

**Option B — Manual:**
```bash
# Terminal 1: Backend API
python run.py

# Terminal 2: Frontend server
python serve_frontend.py
```

### 6. Open the App

Navigate to: **[http://localhost:3000](http://localhost:3000)**

Log in with the admin credentials created in Step 4.

---

## 🧪 Testing with Sample Logs

Three ready-to-use log files are included in `backend/sample_logs/`:

| File | Format | Contains |
|---|---|---|
| `apache_access.log` | Apache Combined | Normal traffic, 404 scans, suspicious endpoints |
| `nginx_access.log` | Nginx Access | Mixed traffic with attack tool user-agents |
| `ssh_auth.log` | SSH Auth | Failed password attempts, brute force patterns |

**To test:**
1. Go to **Logs** in the sidebar
2. Click the upload zone and select any file from `backend/sample_logs/`
3. Watch the **Status** column change from `Processing` → `Done`
4. Navigate to **Threats** to see all detected threats
5. Navigate to **Dashboard** to see charts update

You can also generate synthetic logs:
```bash
python generate_logs.py
```

---

## 🗄️ Database Schema

```
users
  id · username · email · password (bcrypt) · role · created_at

log_files
  id · filename (UUID) · original_name · uploaded_by → users.id
  uploaded_at · file_size · log_type · total_lines · parsed_lines · status

threats
  id · log_file_id → log_files.id · threat_type · severity · source_ip
  target_endpoint · timestamp · raw_log_line · description
  is_false_positive · reviewed · created_at

ip_reputation
  id · ip_address (unique) · threat_count · first_seen · last_seen
  country_code · is_blocked
```

---

## 🔧 Configuration Reference

All configuration lives in `backend/config.py` and is overridden by `.env`:

| Key | Default | Description |
|---|---|---|
| `SECRET_KEY` | (random hex) | Flask session signing key — change in production |
| `DATABASE_URL` | `sqlite:///instance/cipherwatch.db` | SQLite path or PostgreSQL URL |
| `FLASK_ENV` | `development` | `development` enables debugger/reloader |
| `ALLOWED_ORIGINS` | `localhost:3000, 127.0.0.1:5500` | CORS whitelist |
| `MAX_CONTENT_LENGTH` | `None` (unlimited) | Set to e.g. `500 * 1024 * 1024` for a 500MB cap |

---

## 🔒 Security Design

| Concern | Implementation |
|---|---|
| **Password storage** | `bcrypt` with per-user salt — never stored in plaintext |
| **SQL Injection** | All DB queries via SQLAlchemy ORM — zero raw SQL |
| **Path Traversal (uploads)** | `werkzeug.utils.secure_filename` + UUID file renaming |
| **CORS** | Restricted to explicit origins in `.env` |
| **Session management** | Flask-Login server-side sessions with `HttpOnly` cookie |
| **Error handling** | Global exception handler — no stack traces exposed to client |

---

## 🛣️ Roadmap / Future Enhancements

- [ ] Real-time WebSocket push for live threat alerts
- [ ] PostgreSQL support for multi-user production deployments
- [ ] Docker Compose setup (`docker-compose up` — one command to run everything)
- [ ] Threat map — geo-locate attacker IPs on a world map
- [ ] Email / Slack alerting when critical threats are detected
- [ ] MITRE ATT&CK framework mapping for each threat type
- [ ] Role-based access control (Admin / Analyst / Read-only)
- [ ] Pagination controls in the raw log viewer modal

---

## 🤝 Contributing

Contributions are welcome! To contribute:

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/your-feature-name`
3. Commit your changes: `git commit -m 'feat: add your feature'`
4. Push to the branch: `git push origin feature/your-feature-name`
5. Open a Pull Request

Please follow [Conventional Commits](https://www.conventionalcommits.org/) for commit messages.

---

## 📄 License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.

---

## 👤 Author

Built with 🛡️ for the security community.

If you find this project useful, consider giving it a ⭐ on GitHub!

---

<div align="center">

*"The quieter you become, the more you are able to hear."*

**CipherWatch — See Everything. Miss Nothing.**

</div>
