"""RBAC role/permission seeding and initial bootstrap organization/admin."""

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.security import hash_password
from app.models.organization import Organization
from app.models.rbac import Permission, Role, RolePermission
from app.models.user import User
from app.services.detection_rules_engine import seed_detection_rules
from app.services.malware_service import seed_yara_rules
from app.services.ml_service import get_active_ai_model, train_new_model_version

ROLE_DEFINITIONS: dict[str, dict] = {
    "super_admin": {
        "display_name": "Super Administrator",
        "description": "Platform-wide administrator across all organizations.",
        "permissions": ["*"],
    },
    "org_admin": {
        "display_name": "Organization Administrator",
        "description": "Manages users, endpoints, policies, and integrations within a single tenant.",
        "permissions": [
            "org:read",
            "org:update",
            "users:read",
            "users:write",
            "endpoints:read",
            "endpoints:write",
            "endpoints:enroll",
            "events:read",
            "detections:read",
            "alerts:read",
            "alerts:write",
            "incidents:read",
            "incidents:write",
            "response:request",
            "response:approve",
            "reports:read",
            "reports:write",
            "audit:read",
            "apikeys:manage",
        ],
    },
    "soc_analyst": {
        "display_name": "SOC Analyst",
        "description": "Monitors alerts, investigates events, triages incidents, and requests containment.",
        "permissions": [
            "org:read",
            "endpoints:read",
            "events:read",
            "detections:read",
            "alerts:read",
            "alerts:write",
            "incidents:read",
            "incidents:write",
            "response:request",
            "reports:read",
        ],
    },
    "security_investigator": {
        "display_name": "Security Investigator",
        "description": "Performs deep threat hunting, forensic investigation, and incident response.",
        "permissions": [
            "org:read",
            "endpoints:read",
            "events:read",
            "detections:read",
            "alerts:read",
            "alerts:write",
            "incidents:read",
            "incidents:write",
            "response:request",
            "response:approve",
            "reports:read",
            "reports:write",
        ],
    },
    "read_only_auditor": {
        "display_name": "Read-Only Auditor",
        "description": "Read-only access to security posture, reports, and audit trails.",
        "permissions": [
            "org:read",
            "endpoints:read",
            "events:read",
            "detections:read",
            "alerts:read",
            "incidents:read",
            "reports:read",
            "audit:read",
        ],
    },
}

ALL_PERMISSIONS: dict[str, str] = {
    "org:read": "Read organization metadata",
    "org:write": "Create and manage organizations across tenants",
    "org:update": "Update own organization settings",
    "users:read": "List and view users",
    "users:write": "Create, update, and deactivate users",
    "endpoints:read": "View enrolled endpoints and health",
    "endpoints:write": "Modify endpoint metadata and isolation",
    "endpoints:enroll": "Create agent enrollment tokens",
    "events:read": "Search and read telemetry events",
    "detections:read": "View detection rules and results",
    "alerts:read": "View security alerts",
    "alerts:write": "Triage and update alerts",
    "incidents:read": "View security incidents",
    "incidents:write": "Create and update security incidents",
    "response:request": "Request automated containment actions",
    "response:approve": "Approve and execute containment actions",
    "reports:read": "View and export security reports",
    "reports:write": "Generate new security reports",
    "audit:read": "View immutable audit logs",
    "apikeys:manage": "Create and revoke API keys",
}


async def seed_rbac_and_bootstrap(db: AsyncSession) -> None:
    """Ensure RBAC roles/permissions exist and bootstrap initial org/admin if empty."""
    settings = get_settings()

    # 1. Seed permissions
    perm_map: dict[str, Permission] = {}
    existing_perms = (await db.execute(select(Permission))).scalars().all()
    for p in existing_perms:
        perm_map[p.code] = p

    for code, desc in ALL_PERMISSIONS.items():
        if code not in perm_map:
            perm = Permission(code=code, description=desc)
            db.add(perm)
            perm_map[code] = perm
    await db.flush()

    # 2. Seed roles and role_permissions
    role_map: dict[str, Role] = {}
    existing_roles = (await db.execute(select(Role))).scalars().all()
    for r in existing_roles:
        role_map[r.name] = r

    for role_name, meta in ROLE_DEFINITIONS.items():
        role = role_map.get(role_name)
        if role is None:
            role = Role(
                name=role_name,
                display_name=meta["display_name"],
                description=meta["description"],
            )
            db.add(role)
            await db.flush()
            role_map[role_name] = role

        desired_codes = (
            list(ALL_PERMISSIONS.keys())
            if meta["permissions"] == ["*"]
            else meta["permissions"]
        )
        existing_rp = (
            await db.execute(
                select(RolePermission.permission_id).where(
                    RolePermission.role_id == role.id
                )
            )
        ).scalars().all()
        existing_perm_ids = set(existing_rp)

        for code in desired_codes:
            perm = perm_map[code]
            if perm.id not in existing_perm_ids:
                db.add(RolePermission(role_id=role.id, permission_id=perm.id))

    await db.flush()

    # 3. Bootstrap default organization & super_admin only if no organization exists
    if settings.bootstrap_enabled:
        org_count = (await db.execute(select(Organization).limit(1))).scalar_one_or_none()
        if org_count is None:
            org = Organization(
                name=settings.bootstrap_org_name,
                slug=settings.bootstrap_org_slug,
                is_active=True,
                max_endpoints=5000,
                retention_days=90,
                response_policy_mode="monitor_only",
            )
            db.add(org)
            await db.flush()

            super_admin_role = role_map["super_admin"]
            admin_user = User(
                organization_id=org.id,
                role_id=super_admin_role.id,
                email=settings.bootstrap_admin_email.lower(),
                full_name="Platform Super Administrator",
                password_hash=hash_password(settings.bootstrap_admin_password),
                is_active=True,
                mfa_enabled=False,
            )
            db.add(admin_user)

    # 4. Seed built-in MITRE-mapped detection rules, starter YARA rules, and default Isolation Forest model
    await seed_detection_rules(db)
    await seed_yara_rules(db)
    await db.commit()

    if await get_active_ai_model(db) is None:
        await train_new_model_version(db, auto_deploy=True)
        return

    await db.commit()
