# Installation Guide

## Prerequisites

- **Local Development**: Python 3.12+, Node.js 20+, npm 10+
- **Containerized / Production**: Docker Engine 24+, Docker Compose v2

## 1. Local Development Setup

1. Clone or open the `aegis-edr` directory.
2. Copy `.env.example` to `.env` and update secrets if deploying beyond local dev.
3. **Backend**:
   ```bash
   cd backend
   python -m venv .venv
   # Windows PowerShell:
   .\.venv\Scripts\Activate.ps1
   # Linux/macOS:
   # source .venv/bin/activate
   pip install -r requirements.txt
   alembic upgrade head
   uvicorn app.main:app --reload --port 8000
   ```
   By default in development, if `AEGIS_DATABASE_URL` is not overridden, the backend uses local SQLite (`./aegis_edr.db`) and seeds the 5 RBAC roles plus the initial bootstrap organization/super_admin defined in `.env.example` (override `AEGIS_BOOTSTRAP_ADMIN_PASSWORD` in production!).
4. **Frontend**:
   ```bash
   cd frontend
   npm install
   npm run dev
   ```
   Access the SOC Dashboard at `http://localhost:5173`.

## 2. Docker Compose Deployment

1. Copy `.env.example` to `.env` and set strong values for `AEGIS_SECRET_KEY`, `POSTGRES_PASSWORD`, `REDIS_PASSWORD`, `GRAFANA_ADMIN_PASSWORD`, and `AEGIS_BOOTSTRAP_ADMIN_PASSWORD`.
2. Start the stack:
   ```bash
   docker compose up -d --build
   ```
3. Verify health:
   ```bash
   curl http://localhost/api/v1/health/ready
   ```
