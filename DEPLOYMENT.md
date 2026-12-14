# Deployment Guide

## Production Checklist

1. **Secrets**: Generate `AEGIS_SECRET_KEY` (`openssl rand -hex 32`) and unique database/Redis passwords in `.env`. Never commit `.env`.
2. **TLS**: Terminate TLS in `infra/nginx/nginx.conf` with valid CA-signed certificates mounted at `infra/nginx/certs/`.
3. **Database**: PostgreSQL 16 is configured with `pgcrypto` and `uuid-ossp` via `infra/postgres/init.sql`. Run `alembic upgrade head` (executed automatically by `backend/Dockerfile` entrypoint).
4. **Bootstrap**: Change or disable `AEGIS_BOOTSTRAP_ENABLED` after initial administrator onboarding and enforce TOTP MFA for all `super_admin` and `org_admin` accounts.
5. **Monitoring**: Prometheus scrapes `backend:8000/metrics` every 15s; Grafana is exposed on port `3001` (internal network restricted in production firewall).

## Backup & Restoration

- **PostgreSQL backup**:
  ```bash
  docker compose exec postgres pg_dump -U aegis aegis_edr > aegis_backup_$(date +%F).sql
  ```
- **PostgreSQL restore**:
  ```bash
  cat aegis_backup.sql | docker compose exec -T postgres psql -U aegis aegis_edr
  ```
