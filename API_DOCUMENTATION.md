# AegisEDR API Documentation (Phase 1)

Interactive OpenAPI documentation is served by FastAPI at `/api/v1/docs` and `/api/v1/redoc`.

## Authentication & Sessions (`/api/v1/auth`)

- `POST /api/v1/auth/register` — Self-service tenant organization + `org_admin` creation.
- `POST /api/v1/auth/login` — Email/password (+ optional TOTP `mfa_code`) returning JWT access & refresh tokens.
- `POST /api/v1/auth/refresh` — Rotate refresh token (detects token reuse and revokes session).
- `POST /api/v1/auth/logout` — Revoke current session.
- `GET /api/v1/auth/me` — Current user, organization, role, and permission list.
- `POST /api/v1/auth/mfa/setup` & `POST /api/v1/auth/mfa/verify` — TOTP MFA enrollment.
- `POST /api/v1/auth/password-reset/request` & `POST /api/v1/auth/password-reset/confirm` — Password reset flow.
- `GET /api/v1/auth/sessions` & `DELETE /api/v1/auth/sessions/{session_id}` — Session inspection and revocation.

## Organizations (`/api/v1/organizations`)

- `GET /api/v1/organizations` — List all (super_admin) or own organization.
- `POST /api/v1/organizations` — Create tenant (`super_admin` only).
- `GET /api/v1/organizations/{id}` & `PATCH /api/v1/organizations/{id}` — Read/update tenant settings.

## Users (`/api/v1/users`)

- `GET /api/v1/users` — List tenant-scoped users.
- `POST /api/v1/users` — Create user with RBAC role.
- `PATCH /api/v1/users/{id}` — Update user role, name, or active status.

## Endpoints & Telemetry (`/api/v1/endpoints`, `/api/v1/heartbeats`, `/api/v1/events`)

- `POST /api/v1/endpoints/enroll` — Enroll endpoint with `X-Enrollment-Key` API key; returns `endpoint_id`, `agent_secret`, and polling config.
- `GET /api/v1/endpoints/agent/config` — Synchronize agent polling intervals and monitored paths (`X-Agent-Id`, `X-Agent-Secret`).
- `POST /api/v1/heartbeats` — Submit CPU/memory/disk/users/health heartbeat from authenticated agent.
- `POST /api/v1/events` — Batch ingest `process`, `network`, `file`, and `security` telemetry events with nonce deduplication.
- `GET /api/v1/endpoints` — Tenant-scoped endpoint inventory with search and status filters.
- `GET /api/v1/endpoints/{id}`, `GET /api/v1/endpoints/{id}/health`, `/processes`, `/network`, `/files` — Endpoint detail views and telemetry slices.
- `POST /api/v1/endpoints/{id}/revoke` — Revoke active agent credentials.
- `GET /api/v1/events` — Tenant-scoped security event search.

## Detections, Rules, Alerts, Threat Hunting & ML (`/api/v1`)

- `GET /api/v1/detections`, `GET /api/v1/detections/{id}` — List and inspect explainable 0–100 hybrid detections.
- `GET /api/v1/rules`, `PATCH /api/v1/rules/{id}` — List and tune MITRE-mapped detection rules.
- `GET /api/v1/alerts`, `PATCH /api/v1/alerts/{id}` — View and triage risk-scored alerts (`open`, `acknowledged`, `investigating`, `resolved`, `false_positive`).
- `GET /api/v1/hunting/search` — Search ingested telemetry via OpenSearch (when enabled) or PostgreSQL/SQLite.
- `GET /api/v1/ml/models`, `POST /api/v1/ml/train`, `POST /api/v1/ml/models/{id}/deploy`, `POST /api/v1/ml/models/{id}/rollback`, `GET /api/v1/ml/drift`, `POST /api/v1/ml/evaluate-endpoint/{endpoint_id}` — Manage Isolation Forest lifecycle, drift, and on-demand scoring.

## Malware, Ransomware, Threat Intel, Network & MITRE (`/api/v1`)

- `GET /api/v1/malware/overview`, `POST /api/v1/malware/analyze-hash`, `GET/POST /api/v1/malware/yara-rules`, `POST /api/v1/malware/yara-rules/scan-sample` — Hash lookup, YARA management, and safe static scanning.
- `GET /api/v1/ransomware/activity`, `POST /api/v1/ransomware/evaluate/{endpoint_id}` — Behavioral ransomware scoring and process correlation.
- `GET/POST/DELETE /api/v1/threat-intel/indicators`, `POST /api/v1/threat-intel/stix/import` — Indicator CRUD and STIX 2.1 bundle ingestion.
- `GET /api/v1/network/threats` — Outbound destination summary, malicious IP matches, and beacon periodicity detection.
- `GET /api/v1/mitre/coverage` — MITRE ATT&CK v16.1 coverage matrix.

## Incidents & Response Orchestration (`/api/v1/incidents`, `/api/v1/response`)

- `GET/POST /api/v1/incidents`, `POST /api/v1/incidents/correlate`, `PATCH /api/v1/incidents/{id}`, `POST /api/v1/incidents/{id}/evidence`, `GET /api/v1/incidents/{id}/timeline`, `GET /api/v1/incidents/{id}/export` — Full incident lifecycle and dossier export.
- `GET/POST /api/v1/response/actions`, `POST /api/v1/response/actions/{id}/approve`, `POST /api/v1/response/actions/{id}/cancel`, `GET /api/v1/response/agent/pending`, `POST /api/v1/response/agent/results/{id}` — Policy-gated, allowlisted response orchestration.

## AI Security Assistant, Reports & Integrations (`/api/v1`)

- `POST /api/v1/ai/analyze`, `POST /api/v1/ai/summarize-incident` — Evidence-grounded AI security assistant with untrusted-telemetry sanitization and human-authorization guardrails.
- `GET/POST /api/v1/reports`, `GET /api/v1/reports/{id}/download` — Tenant-scoped PDF and CSV report generation and download across 9 report types.
- `GET/POST/PATCH/DELETE /api/v1/integrations` — Tenant-scoped external threat intel, webhook, and LLM configuration (API keys masked on read).

## API Keys, Audit Logs & Health

- `GET /api/v1/api-keys`, `POST /api/v1/api-keys`, `DELETE /api/v1/api-keys/{id}` — Manage agent enrollment keys.
- `GET /api/v1/audit-logs` — Tenant-scoped immutable audit log stream.
- `GET /api/v1/dashboard/summary` — Live database metrics for SOC Overview.
- `GET /api/v1/health/live` & `GET /api/v1/health/ready` — Liveness & DB readiness probes.
