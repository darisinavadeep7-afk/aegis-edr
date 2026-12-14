# AegisEDR System Architecture

## High-Level Architecture

```
ENDPOINTS (Windows Agent / Linux Agent) [Phase 2-3]
    |  HTTPS/TLS + Per-Agent Credentials + Replay Nonces
    v
NGINX REVERSE PROXY (TLS, Rate Limiting, Security Headers)
    |
    v
FASTAPI CONTROL & INGESTION PLANE (/api/v1)
    ├── Auth, MFA & RBAC Service (JWT + Rotating Refresh Tokens) [Phase 1]
    ├── Multi-Tenant Organization & API Key Service            [Phase 1]
    ├── Immutable Audit Trail & Prometheus Metrics             [Phase 1]
    ├── Endpoint Registry & Heartbeat Service                  [Phase 2]
    ├── Telemetry Ingestion & Event Processing Engine          [Phase 3-4]
    ├── Hybrid Detection (Rules + Isolation Forest AI)         [Phase 4-5]
    ├── Malware / Ransomware / Threat Intel / MITRE ATT&CK     [Phase 6-7]
    └── Incident Correlation & Approval-Gated Response Engine  [Phase 8]
    |
    v
DATA STORAGE TIER
    ├── PostgreSQL 16 (Relational Entities, RBAC, Incidents, Audit Logs)
    ├── OpenSearch 2.x (High-Volume Searchable Telemetry Events)
    └── Redis 7 (Rate Limiting, Transient Queues, Caching)
    |
    v
REACT SOC DASHBOARD (TypeScript, Tailwind CSS, TanStack Query)
```

## Phase 1 Backend Module Layout

- `backend/app/core/` — Configuration (`config.py`), Argon2id/JWT/TOTP cryptography (`security.py`), structured JSON logs (`logging.py`), centralized domain error handlers (`exceptions.py`), rate limiter (`rate_limit.py`).
- `backend/app/db/` — Async SQLAlchemy engine/session factory (`session.py`) and declarative base (`base.py`).
- `backend/app/models/` — Normalized ORM models for all 22 AegisEDR tables, portable across PostgreSQL and SQLite.
- `backend/app/api/deps.py` — `get_current_context`, `require_permissions`, `require_super_admin`, and `resolve_tenant_scope` for strict RBAC and tenant isolation.
- `backend/app/api/v1/` — REST endpoints for `auth`, `organizations`, `users`, `api_keys`, `audit_logs`, `dashboard`, and `health`.
