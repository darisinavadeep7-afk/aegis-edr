# Security Architecture & Policy (`SECURITY.md`)

## Implemented Security Controls (Phase 1)

1. **Password Hashing**: Argon2id (`time_cost=3, memory_cost=65536, parallelism=2`) via `argon2-cffi`. Strong password complexity enforced (12+ chars with uppercase, lowercase, and numeric characters).
2. **Session & Token Security**: Short-lived JWT access tokens (15m default) + database-tracked rotating refresh tokens (`UserSession`). Refresh token reuse revokes the session family immediately and records an audit event.
3. **MFA**: TOTP MFA (`pyotp`) supported at login and via `/api/v1/auth/mfa/*`.
4. **RBAC & Multi-Tenant Isolation**: Five roles (`super_admin`, `org_admin`, `soc_analyst`, `security_investigator`, `read_only_auditor`) enforced via FastAPI dependencies (`require_permissions`, `resolve_tenant_scope`). Cross-tenant queries return `403 Forbidden`.
5. **Transport & HTTP Hardening**: Security response headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`), sliding-window rate limiting, and non-root Docker container users (`uid 10001`).
6. **Audit Trail**: Authentication events, MFA enrollment, tenant provisioning, user changes, API key actions, incident mutations, report exports, and response actions are persisted to `audit_logs`.
7. **Response Orchestration Guardrails**: Only strictly allowlisted actions are permitted (arbitrary shell execution is prohibited); critical OS processes and loopback addresses are protected by allowlists; `monitor_only` is the default organization policy.
8. **AI Assistant Prompt-Injection Defense**: Telemetry strings are sanitized (`sanitize_untrusted_telemetry`) to strip directive patterns, findings are strictly grounded in database evidence with explicit uncertainty notes, and automated containment can never be initiated by the assistant without human approval.
9. **Integration Secret Masking**: External provider API keys are stored in `integrations.config_json` and never returned in plaintext via API responses (`has_api_key` boolean indicator only).

## Non-Goals & Prohibited Behaviors

AegisEDR will never implement stealth malware, credential harvesting, keystroke logging, unauthorized network scanning, or unauthenticated shell execution.
