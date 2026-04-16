# mustdo.md — Log Analyzer & Threat Detection System
# Full-Stack Web Application — Complete Implementation Blueprint
# READ THIS ENTIRE FILE BEFORE WRITING A SINGLE LINE OF CODE.

---

## 🎯 PROJECT IDENTITY

- **Project Name:** CipherWatch — Log Analyzer & Threat Detection System
- **Purpose:** A production-ready, full-stack cybersecurity web application that ingests system/server log files, parses them in real time, detects threats using rule-based logic, visualizes attack patterns on a live dashboard, and stores historical threat intelligence in a database.
- **Target User:** Security analysts, SOC teams, and developers who want to monitor server health and detect intrusions via log analysis.
- **Resume Context:** This project is built for a beginner cybersecurity student targeting Penetration Testing / Red Team roles. It must demonstrate deep understanding of attack patterns (brute force, SQLi, XSS, port scanning, DDoS patterns) — framed from an attacker's perspective.

---

## 🏗️ TECH STACK — NON-NEGOTIABLE

### Backend
- **Runtime:** Python 3.11+
- **Framework:** Flask (with Flask-RESTful for API structure)
- **Log Parsing:** Python `re` (regex), `pandas` for bulk processing
- **Threat Detection Engine:** Custom Python rule engine (`detector.py`)
- **Database ORM:** SQLAlchemy
- **Database:** SQLite (development) — schema must be portable to PostgreSQL
- **Authentication:** Flask-Login + bcrypt password hashing
- **File Handling:** Werkzeug secure file upload
- **CORS:** Flask-CORS enabled for all API routes
- **Environment Config:** python-dotenv for `.env` management
- **Scheduler:** APScheduler for periodic log re-scan jobs

### Frontend
- **Structure:** Single Page Application (SPA)
- **Core:** Vanilla HTML5 + CSS3 + JavaScript (ES6+)
- **Charts & Visualizations:** Chart.js v4
- **Icons:** Lucide Icons (CDN)
- **Fonts:** Use `JetBrains Mono` for data/code elements + `Syne` for headings (Google Fonts) — gives a sharp, technical, cybersecurity aesthetic
- **Animations:** CSS keyframes + JS IntersectionObserver for scroll reveals
- **HTTP Client:** Native Fetch API (no jQuery, no Axios)
- **No frontend frameworks** (no React, no Vue) — keep it pure for simplicity and fast load

### DevOps / Project Hygiene
- **Version Control:** Git — commit after every major feature
- **Dependency Management:** `requirements.txt` with pinned versions
- **Environment:** `.env` file for secrets (never hardcode)
- **Folder Structure:** Strictly follow the structure defined below
- **README.md:** Must be comprehensive (setup, screenshots, feature list, detection rules explained)

---

## 📁 MANDATORY FOLDER STRUCTURE

```
cipherwatch/
│
├── backend/
│   ├── app.py                  # Flask app factory & entry point
│   ├── config.py               # Config classes (Dev, Prod)
│   ├── models.py               # SQLAlchemy DB models
│   ├── parser.py               # Log file parsing logic
│   ├── detector.py             # Threat detection rule engine
│   ├── routes/
│   │   ├── __init__.py
│   │   ├── auth.py             # Login/logout/register routes
│   │   ├── logs.py             # Upload & fetch log routes
│   │   ├── threats.py          # Threat data API routes
│   │   └── dashboard.py        # Stats & summary API routes
│   ├── utils/
│   │   ├── __init__.py
│   │   ├── ip_utils.py         # IP validation & geolocation helpers
│   │   └── file_utils.py       # File type validation helpers
│   ├── sample_logs/
│   │   ├── apache_access.log   # Sample Apache log with embedded attacks
│   │   ├── ssh_auth.log        # Sample SSH brute force log
│   │   └── nginx_access.log    # Sample Nginx log
│   ├── uploads/                # Uploaded log files (gitignored)
│   ├── instance/
│   │   └── cipherwatch.db      # SQLite DB (gitignored)
│   └── requirements.txt
│
├── frontend/
│   ├── index.html              # Landing / Login page
│   ├── dashboard.html          # Main analytics dashboard
│   ├── logs.html               # Log upload & raw log viewer
│   ├── threats.html            # Threat intelligence table
│   ├── reports.html            # Exportable reports page
│   ├── css/
│   │   ├── main.css            # Global styles, CSS variables, typography
│   │   ├── dashboard.css       # Dashboard-specific styles
│   │   ├── components.css      # Reusable component styles
│   │   └── animations.css      # All keyframe animations
│   └── js/
│       ├── api.js              # All fetch() calls to Flask API
│       ├── dashboard.js        # Dashboard charts & live stats
│       ├── logs.js             # File upload & log table rendering
│       ├── threats.js          # Threat table, filters, pagination
│       ├── reports.js          # Report generation & export
│       └── auth.js             # Login/register form logic
│
├── .env                        # Environment variables (gitignored)
├── .gitignore
├── run.py                      # App entry point (python run.py)
└── README.md
```

---

## 🗄️ DATABASE SCHEMA — IMPLEMENT EXACTLY

### Table: `users`
```sql
id          INTEGER PRIMARY KEY AUTOINCREMENT
username    TEXT NOT NULL UNIQUE
email       TEXT NOT NULL UNIQUE
password    TEXT NOT NULL  -- bcrypt hashed
created_at  DATETIME DEFAULT CURRENT_TIMESTAMP
role        TEXT DEFAULT 'analyst'  -- 'analyst' or 'admin'
```

### Table: `log_files`
```sql
id            INTEGER PRIMARY KEY AUTOINCREMENT
filename      TEXT NOT NULL
original_name TEXT NOT NULL
uploaded_by   INTEGER REFERENCES users(id)
uploaded_at   DATETIME DEFAULT CURRENT_TIMESTAMP
file_size     INTEGER
log_type      TEXT  -- 'apache', 'nginx', 'ssh', 'custom'
total_lines   INTEGER
parsed_lines  INTEGER
status        TEXT DEFAULT 'pending'  -- 'pending', 'processing', 'done', 'error'
```

### Table: `threats`
```sql
id              INTEGER PRIMARY KEY AUTOINCREMENT
log_file_id     INTEGER REFERENCES log_files(id)
threat_type     TEXT NOT NULL   -- see threat types below
severity        TEXT NOT NULL   -- 'critical', 'high', 'medium', 'low'
source_ip       TEXT
target_endpoint TEXT
timestamp       DATETIME
raw_log_line    TEXT
description     TEXT
is_false_positive BOOLEAN DEFAULT FALSE
reviewed        BOOLEAN DEFAULT FALSE
created_at      DATETIME DEFAULT CURRENT_TIMESTAMP
```

### Table: `ip_reputation`
```sql
id           INTEGER PRIMARY KEY AUTOINCREMENT
ip_address   TEXT UNIQUE NOT NULL
threat_count INTEGER DEFAULT 0
first_seen   DATETIME
last_seen    DATETIME
country_code TEXT
is_blocked   BOOLEAN DEFAULT FALSE
```

---

## 🔍 THREAT DETECTION ENGINE — IMPLEMENT ALL RULES

### File: `backend/detector.py`

Implement ALL of the following detection rules. Each rule must return: `{threat_type, severity, source_ip, target_endpoint, description, raw_line}`

#### 1. Brute Force Detection (Severity: CRITICAL)
- **Rule:** Same IP has 5+ failed login attempts (HTTP 401 or SSH "Failed password") within any 60-second window
- **Log signals:** `401`, `403`, `"Failed password"`, `"authentication failure"`
- **Description:** "Brute force attack detected — {count} failed attempts from {ip} in 60s"

#### 2. SQL Injection Detection (Severity: HIGH)
- **Rule:** URL or query string contains SQL injection patterns
- **Patterns to detect:** `UNION SELECT`, `' OR '1'='1`, `DROP TABLE`, `INSERT INTO`, `--`, `; SELECT`, `xp_cmdshell`, `EXEC(`, `CAST(`, `CONVERT(`
- **Description:** "SQL Injection attempt detected in request from {ip} targeting {endpoint}"

#### 3. XSS Detection (Severity: HIGH)
- **Rule:** URL or body contains XSS patterns
- **Patterns:** `<script>`, `javascript:`, `onerror=`, `onload=`, `alert(`, `document.cookie`, `eval(`, `String.fromCharCode`
- **Description:** "Cross-Site Scripting (XSS) attempt from {ip}"

#### 4. Directory Traversal Detection (Severity: HIGH)
- **Rule:** Request contains path traversal sequences
- **Patterns:** `../`, `..\`, `%2e%2e`, `%2f`, `/etc/passwd`, `/etc/shadow`, `boot.ini`, `win.ini`
- **Description:** "Directory traversal attempt from {ip} — attempted to access {path}"

#### 5. Port Scan / Probe Detection (Severity: MEDIUM)
- **Rule:** Same IP accesses 10+ distinct non-existent endpoints (HTTP 404) within 30 seconds
- **Description:** "Port/endpoint scanning detected — {ip} probed {count} endpoints in 30s"

#### 6. DDoS Pattern Detection (Severity: CRITICAL)
- **Rule:** Single IP generates 100+ requests within 10 seconds
- **Description:** "Potential DDoS — {ip} sent {count} requests in 10 seconds"

#### 7. Suspicious User-Agent Detection (Severity: MEDIUM)
- **Rule:** Requests from known scanner/attack tool user agents
- **Patterns:** `sqlmap`, `nikto`, `nmap`, `masscan`, `zgrab`, `dirbuster`, `gobuster`, `hydra`, `metasploit`, `burpsuite`, `nessus`, `acunetix`, `openvas`
- **Description:** "Known attack tool detected: {user_agent} from {ip}"

#### 8. SSH Brute Force (Severity: CRITICAL)
- **Rule:** 3+ `"Failed password"` entries for same user/IP in auth.log
- **Description:** "SSH brute force targeting user {username} from {ip}"

#### 9. Privilege Escalation Attempt (Severity: HIGH)
- **Rule:** Log contains `sudo`, `su -`, `passwd`, `chmod 777`, `chown root` from non-root sessions
- **Description:** "Possible privilege escalation attempt detected"

#### 10. Abnormal HTTP Method (Severity: LOW)
- **Rule:** Requests using `TRACE`, `TRACK`, `CONNECT`, `DELETE`, `PUT` on unexpected endpoints
- **Description:** "Unusual HTTP method {method} used by {ip}"

---

## 🎨 UI/UX DESIGN RULES — FOLLOW PRECISELY

### Color Palette (Dark Cybersecurity Theme)
```css
:root {
  --bg-primary:     #0a0e1a;   /* Deep navy black — main background */
  --bg-secondary:   #0f1629;   /* Slightly lighter — card backgrounds */
  --bg-tertiary:    #1a2035;   /* Elevated surfaces */
  --accent-primary: #00d4ff;   /* Cyan — primary highlights */
  --accent-danger:  #ff3b5c;   /* Red — critical threats */
  --accent-warning: #ffb020;   /* Amber — medium threats */
  --accent-success: #00e676;   /* Green — safe/clear status */
  --accent-info:    #7c4dff;   /* Purple — informational */
  --text-primary:   #e8f0fe;   /* Near-white text */
  --text-secondary: #7a8ba8;   /* Muted text */
  --border-color:   #1e2d45;   /* Subtle borders */
  --glow-cyan:      0 0 20px rgba(0, 212, 255, 0.3);
  --glow-red:       0 0 20px rgba(255, 59, 92, 0.3);
}
```

### Typography
```css
/* Headings and UI labels */
@import url('https://fonts.googleapis.com/css2?family=Syne:wght@400;600;700;800&family=JetBrains+Mono:wght@300;400;500;700&display=swap');

font-family: 'Syne', sans-serif;        /* All headings, nav, buttons */
font-family: 'JetBrains Mono', monospace; /* All data, IPs, timestamps, code */
```

### Visual Design Rules
- Background must have a subtle animated grid pattern (CSS grid lines, very low opacity)
- All cards must have a `1px` border using `--border-color` with a subtle glow on hover
- Critical threats must pulse with a red glow animation
- Use a scanline effect overlay on the hero/header (CSS `repeating-linear-gradient`)
- All stat numbers must count up from 0 on page load (JS counter animation)
- Sidebar navigation must be collapsible
- Every table row must highlight on hover with a cyan left-border flash
- Use `backdrop-filter: blur()` on modal overlays
- All severity badges: CRITICAL=red, HIGH=orange, MEDIUM=amber, LOW=blue (pill shape)
- Loading states: animated skeleton loaders (no spinners)
- Empty states: custom SVG illustration with helpful message

### Pages to Build

#### 1. `index.html` — Login Page
- Full-screen dark background with animated particle/matrix-rain effect (JS Canvas)
- Centered login card with glassmorphism effect
- "CipherWatch" logo with cyan glow
- Username + Password fields with animated label float
- "Remember me" toggle
- Error state: card shakes on wrong credentials

#### 2. `dashboard.html` — Main Dashboard
- Top navbar: logo, breadcrumb, notification bell (threat count badge), user avatar
- Collapsible left sidebar with icons: Dashboard, Logs, Threats, Reports, Settings
- **Stat Cards Row (4 cards):**
  - Total Logs Analyzed (counter animation)
  - Total Threats Detected (red glow if >0)
  - Critical Threats (pulsing red badge)
  - IPs Flagged
- **Charts Section:**
  - Threats Over Time — Line chart (last 7 days)
  - Threat Type Breakdown — Doughnut chart
  - Top 5 Offending IPs — Horizontal bar chart
  - Severity Distribution — Stacked bar chart
- **Recent Threats Table** (last 10, with severity badge, IP, type, timestamp)
- **Live Feed Panel** (right side): scrolling list of latest log events

#### 3. `logs.html` — Log Upload & Viewer
- Drag-and-drop upload zone (dashed border, cyan on drag-over)
- Supported formats badge: `.log`, `.txt`, `.gz`
- Upload progress bar (animated)
- Log type auto-detection with manual override dropdown
- Uploaded files table: filename, size, type, status (processing/done), actions
- **Raw Log Viewer:** clicking a file opens a modal with syntax-highlighted log lines
- Color-code log lines: errors=red, warnings=amber, info=cyan, normal=white

#### 4. `threats.html` — Threat Intelligence
- Full threat table with columns: Severity, Type, Source IP, Target, Timestamp, Status, Actions
- Filter bar: by severity, threat type, date range, IP address
- Sortable columns
- Pagination (20 per page)
- Bulk actions: Mark as reviewed, Mark as false positive, Export selected
- Clicking a row opens a detailed threat modal with:
  - Full raw log line
  - Attack explanation (what this attack type means)
  - Recommended mitigation steps
  - IP reputation info

#### 5. `reports.html` — Reports
- Generate PDF/CSV report button
- Date range picker
- Report preview panel
- Summary stats: total threats by type, most targeted endpoints, most active attacker IPs
- Export as CSV button (client-side JS CSV generation)

---

## 🔌 API ENDPOINTS — IMPLEMENT ALL

### Authentication
```
POST   /api/auth/register     — Register new user
POST   /api/auth/login        — Login, return session
POST   /api/auth/logout       — Logout
GET    /api/auth/me           — Get current user info
```

### Log Files
```
POST   /api/logs/upload       — Upload log file (multipart/form-data)
GET    /api/logs              — List all uploaded log files
GET    /api/logs/<id>         — Get specific log file details
DELETE /api/logs/<id>         — Delete a log file
GET    /api/logs/<id>/raw     — Get raw log content (paginated)
POST   /api/logs/<id>/reparse — Re-run detection on a log file
```

### Threats
```
GET    /api/threats                    — List all threats (filterable)
GET    /api/threats/<id>               — Get specific threat details
PATCH  /api/threats/<id>/review        — Mark as reviewed
PATCH  /api/threats/<id>/false-positive — Mark as false positive
GET    /api/threats/export             — Export threats as CSV
```

### Dashboard
```
GET    /api/dashboard/stats            — Summary stats (counts)
GET    /api/dashboard/timeline         — Threats per day (last 7 days)
GET    /api/dashboard/by-type          — Threat count by type
GET    /api/dashboard/top-ips          — Top 5 offending IPs
GET    /api/dashboard/severity-dist    — Severity distribution
```

### Reports
```
GET    /api/reports/summary            — Full report summary data
GET    /api/reports/export/csv         — Download CSV report
```

---

## ⚙️ BACKEND IMPLEMENTATION RULES

1. **Every Flask route must have proper error handling** — use `try/except` with meaningful HTTP status codes (400, 401, 403, 404, 422, 500)
2. **All API responses must follow this JSON structure:**
```json
{
  "success": true,
  "data": {},
  "message": "Human readable message",
  "error": null
}
```
3. **File uploads must be validated:**
   - Allowed extensions: `.log`, `.txt`, `.gz`, `.zip`
   - Max file size: 50MB
   - Use `werkzeug.utils.secure_filename` always
   - Store files in `backend/uploads/` with UUID-based filenames
4. **Log parsing must be async-safe** — process large files line by line, not all at once
5. **All database writes must use transactions** — rollback on failure
6. **Never store plaintext passwords** — always use `bcrypt.generate_password_hash()`
7. **CORS must be configured** to allow `http://localhost:3000` and `http://127.0.0.1:5500`
8. **All timestamps must be stored as UTC** in the database
9. **Implement request logging** — log every API call to console in development
10. **Use Flask Blueprints** for all route files — register in `app.py`

---

## 🎨 FRONTEND IMPLEMENTATION RULES

1. **No page refreshes** — all data loads via `fetch()` API calls dynamically
2. **Show loading skeletons** while fetching data — never show empty white space
3. **All Chart.js charts must have:**
   - Dark background matching `--bg-secondary`
   - Grid lines using `--border-color`
   - Tooltips with custom dark styling
   - Smooth animations on load
4. **Responsive breakpoints:** Desktop (1280px+), Tablet (768px), Mobile (375px)
5. **All fetch calls must handle errors gracefully** — show toast notifications for errors
6. **Implement a toast notification system** (top-right corner):
   - Green toast = success
   - Red toast = error
   - Amber toast = warning
   - Auto-dismiss after 4 seconds
7. **All forms must have client-side validation** before submitting to API
8. **File upload must show real progress** — use `XMLHttpRequest` with `onprogress` event
9. **Sidebar active state** must update based on current page
10. **All tables must support keyboard navigation** (arrow keys to move rows)
11. **Implement dark/light mode toggle** stored in `localStorage` (default: dark)
12. **All IP addresses in the UI must be displayed in monospace font** (`JetBrains Mono`)
13. **Severity badges must be consistent everywhere** — use a shared CSS class system

---

## 🚫 DOS AND DON'TS

### ✅ MUST DO
- Use semantic HTML5 tags (`<main>`, `<nav>`, `<section>`, `<article>`, `<aside>`)
- Add `aria-label` attributes to all interactive elements for accessibility
- Use CSS custom properties (variables) for ALL colors — never hardcode hex values
- Add a `favicon.ico` — use a shield or lock icon
- Add meta description and Open Graph tags to all HTML pages
- Commit a `.gitignore` that ignores: `*.db`, `uploads/`, `.env`, `__pycache__/`, `*.pyc`
- Add inline comments to all detection rules in `detector.py` explaining the attack type
- Add `OWASP` references in code comments for SQLi, XSS, and Path Traversal rules
- Generate 3 realistic sample log files with at least 500 lines each including embedded attacks
- Write a comprehensive `README.md` with: project overview, setup instructions, feature list, screenshot placeholder section, detection rules table, and future roadmap

### ❌ NEVER DO
- Never use `SELECT *` in SQL queries — always specify columns
- Never use `eval()` in JavaScript
- Never store API keys or secrets in frontend JS files
- Never use `innerHTML` with unsanitized user input — use `textContent` or sanitize
- Never use inline styles for colors — always use CSS classes/variables
- Never use `alert()` or `confirm()` — use the custom toast system
- Never use `*` for CORS in production configuration
- Never skip error handling in any API route
- Never commit the `uploads/` folder or `.env` file
- Never use `md5` for password hashing — use `bcrypt` only
- Never load Chart.js or other libraries from unknown CDNs — use `cdnjs.cloudflare.com`
- Never use `float` for layout — use `flexbox` or `CSS Grid` only
- Never write SQL strings manually — use SQLAlchemy ORM methods

---

## 📦 REQUIRED PYTHON PACKAGES — `requirements.txt`

```
Flask==3.0.0
Flask-RESTful==0.3.10
Flask-SQLAlchemy==3.1.1
Flask-Login==0.6.3
Flask-CORS==4.0.0
Flask-Bcrypt==1.0.1
python-dotenv==1.0.0
pandas==2.1.4
Werkzeug==3.0.1
APScheduler==3.10.4
SQLAlchemy==2.0.23
```

---

## 🔐 SECURITY IMPLEMENTATION CHECKLIST

- [ ] All uploaded files are scanned for path traversal in filenames
- [ ] File content is validated (not just extension)
- [ ] All database queries use parameterized inputs (no raw string formatting)
- [ ] Session cookies have `HttpOnly` and `SameSite=Strict` flags
- [ ] Rate limiting on `/api/auth/login` (max 5 attempts per minute per IP)
- [ ] All sensitive routes require `@login_required` decorator
- [ ] Error messages never expose stack traces in production
- [ ] Input length limits enforced on all form fields

---

## 🧪 SAMPLE LOG FILE REQUIREMENTS

### `apache_access.log` must contain:
- Normal GET requests (at least 200 lines)
- SQL injection attempts in query strings (at least 10 lines)
- XSS attempts (at least 5 lines)
- Brute force pattern (50+ 401 responses from same IP in short time window)
- Directory traversal attempts (at least 5 lines)
- Sqlmap user-agent requests (at least 3 lines)
- DDoS pattern (100 requests from one IP in rapid succession)

### `ssh_auth.log` must contain:
- Normal successful logins
- Failed password attempts (brute force pattern — same IP, multiple users)
- Invalid user attempts
- Root login attempts

### `nginx_access.log` must contain:
- Normal traffic
- Port scan pattern (many 404s from same IP)
- Suspicious user-agent strings
- Large file download attempts

---

## 🚀 PRODUCTION READINESS CHECKLIST

Before considering the project complete, verify ALL of the following:

- [ ] App runs with `python run.py` with no errors
- [ ] All 5 HTML pages load correctly and are fully responsive
- [ ] File upload works for all 3 sample log files
- [ ] All 10 threat detection rules fire correctly on sample data
- [ ] All Chart.js charts render with real data from the API
- [ ] Login/logout flow works correctly
- [ ] All API endpoints return correct JSON structure
- [ ] Threat table filtering and pagination works
- [ ] CSV export downloads a valid file
- [ ] No browser console errors on any page
- [ ] All toast notifications appear correctly
- [ ] Mobile layout is usable on 375px width
- [ ] README.md is complete with setup instructions

---

## 🏁 STARTUP COMMAND

```bash
# Install dependencies
pip install -r backend/requirements.txt

# Set up environment
cp .env.example .env

# Initialize database
python -c "from backend.app import create_app; from backend.models import db; app = create_app(); app.app_context().push(); db.create_all()"


