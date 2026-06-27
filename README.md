# MediShield — Healthcare Data Loss Prevention System

A **Data Loss Prevention (DLP)** web application for a healthcare database, built with
**Flask** and **MySQL**. It sits between users and a sensitive patient database,
inspecting every SQL query in real time and enforcing security policies to prevent
data leakage, misuse, and malicious access.

Users submit queries through a web dashboard; the DLP engine analyzes each query,
decides whether to **allow, mask, or block** it, and records the decision in an audit
trail. Administrators can manage users, policies, alerts, and review activity.

## Key Features

- **SQL inspection engine** — parses each query and runs it through a layered policy pipeline before execution.
- **SQL injection detection** — flags and blocks suspicious / malformed query patterns.
- **Data masking** — automatically redacts sensitive columns (e.g. patient identifiers) based on the user's role.
- **Role-based access control** — restricts which tables/columns a user can reach.
- **Volume monitoring** — warns, blocks, or limits queries that pull abnormally large numbers of rows per query/session.
- **Behavior analysis & risk scoring** — tracks user behavior and assigns risk levels (watchlist / restricted / suspended).
- **Audit logging** — every query and policy decision is logged for compliance review.
- **Admin dashboard** — manage users, policies, alerts, audit logs, and per-user activity.

## Tech Stack

- **Python / Flask** (Flask-Login, Flask-Bcrypt, Flask-WTF / CSRF)
- **MySQL** via PyMySQL
- **sqlparse** for SQL analysis
- **Jinja2** templates for the dashboard UI

## Project Structure

```
healthcare_dlp/
├── app.py                 # Flask app + blueprint registration
├── config.py              # Loads settings from environment
├── db.py                  # MySQL connection helper
├── database/
│   ├── schema.sql         # Database schema
│   ├── seed_data.sql      # Sample data
│   ├── policies.sql       # DLP policy definitions
│   └── setup_db.py        # DB bootstrap script
├── dlp/                   # DLP engine
│   ├── engine.py          # Orchestrates the policy pipeline
│   ├── sql_parser.py      # Parses incoming SQL
│   ├── injection_detector.py
│   ├── data_masking.py
│   ├── access_control.py
│   ├── volume_monitor.py
│   ├── behavior_analyzer.py
│   └── audit_logger.py
├── routes/                # auth, query, admin blueprints
├── templates/             # Dashboard UI (Jinja2)
└── requirements.txt
```

## Getting Started

### Prerequisites
- Python 3.10+
- MySQL server

### 1. Setup
```bash
python -m venv venv
# Windows:
venv\Scripts\activate
# macOS/Linux:
source venv/bin/activate

pip install -r requirements.txt
```

### 2. Configure environment
Copy `.env.example` to `.env` and fill in your own values:
```bash
cp .env.example .env
```

### 3. Initialize the database
```bash
python database/setup_db.py
```

### 4. Run the app
```bash
python app.py
```
The app starts on `http://localhost:5000`. Log in and start submitting queries
through the dashboard.

## Notes
This is an academic / portfolio project demonstrating database security and DLP
concepts. The real `.env` (credentials and secret key) is intentionally **not**
included — configure your own using `.env.example`.
