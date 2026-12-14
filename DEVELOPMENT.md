# Development Guide

## Running Automated Tests

```bash
cd backend
pytest -v
```

## Database Migrations (Alembic)

Create a new migration after modifying `backend/app/models/`:
```bash
cd backend
alembic revision --autogenerate -m "describe_change"
alembic upgrade head
```

## Frontend Type Checking & Build

```bash
cd frontend
npx tsc --noEmit
npm run build
```

## Code Quality Standards

- All backend endpoints require explicit authentication and permission dependencies (`require_permissions`) unless intentionally public (`/health/*`, `/auth/login`, `/auth/refresh`, `/auth/register`, `/auth/password-reset/*`).
- Every tenant-owned query must call `resolve_tenant_scope` or filter by `ctx.organization.id`.
- Never return plaintext secrets or mock security telemetry.
