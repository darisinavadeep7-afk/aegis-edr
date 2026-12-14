# AegisEDR — Enterprise AI-Powered Endpoint Detection and Response Platform

**AegisEDR** is a modular, multi-tenant Endpoint Detection and Response (EDR) platform designed for Security Operations Centers (SOCs), MSSPs, and enterprise IT security teams.

> **Current Implementation Status: All 10 Development Phases Implemented & Verified**  
> Complete enterprise EDR control plane, cross-platform Windows/Linux agent, hybrid rule + Isolation Forest AI detection, malware/YARA & ransomware protection, STIX 2.1 threat intelligence, MITRE ATT&CK v16.1 coverage, incident management, policy-gated response orchestration, AI Security Assistant, and PDF/CSV reporting.

## Implemented Capabilities (Phase 1)

- **Backend Control Plane (FastAPI + Python 3.12 + SQLAlchemy 2.0 + Alembic)**
  - Normalized 22-table multi-tenant database schema (`organizations`, `users`, `roles`, `permissions`, `user_sessions`, `api_keys`, `endpoints`, `security_events`, `detection_rules`, `detection_results`, `incidents`, `alerts`, `response_actions`, `audit_logs`, etc.).
  - Argon2id password hashing, JWT access tokens, rotating refresh tokens with reuse detection, TOTP MFA enrollment/verification, and password reset tokens.
  - 5-role RBAC (`super_admin`, `org_admin`, `soc_analyst`, `security_investigator`, `read_only_auditor`) with strict tenant boundary enforcement.
  - Immutable audit logging, sliding-window rate limiting, security response headers, structured JSON logging, and `/metrics` Prometheus instrumentation.
- **Enterprise Dark SOC Frontend (React + TypeScript + Vite + Tailwind CSS)**
  - SOC Login & Self-Service Tenant Onboarding (`POST /api/v1/auth/register`).
  - Overview Dashboard backed by live `/api/v1/dashboard/summary` database metrics.
  - User & RBAC Management, Multi-Tenant Organizations view, MFA Enrollment, Session Management, and Agent Enrollment API Key Management.
  - Full 20-section SOC sidebar navigation (upcoming Phase 2–10 views explicitly labeled as roadmap items).
- **Infrastructure & CI**
  - Dockerfiles, `docker-compose.yml` (PostgreSQL 16, Redis 7, OpenSearch 2.17, Nginx, Prometheus, Grafana), and GitHub Actions CI workflow.

## Quick Start (Local Development)

### Backend
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
alembic upgrade head
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

### Frontend
```powershell
cd frontend
npm install
npm run dev
```

### Automated Tests
```powershell
cd backend
pytest -v
```

See [INSTALLATION.md](INSTALLATION.md), [ARCHITECTURE.md](ARCHITECTURE.md), and [SECURITY.md](SECURITY.md) for full details.
