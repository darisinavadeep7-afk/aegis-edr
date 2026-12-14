"""Secure, policy-gated response orchestration engine with allowlists and audit trails."""

from datetime import UTC, datetime
import ipaddress
from typing import Any
import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import AuthorizationError, ConflictError, NotFoundError
from app.models.endpoint import AgentCredential, Endpoint
from app.models.organization import Organization
from app.models.response import ResponseAction
from app.services.audit_service import record_audit_event

ALLOWED_ACTION_TYPES = {
    "terminate_process",
    "quarantine_file",
    "isolate_endpoint",
    "unisolate_endpoint",
    "block_network_destination",
    "disable_agent_credential",
    "collect_forensic_telemetry",
}

HIGH_IMPACT_ACTIONS = {
    "isolate_endpoint",
    "disable_agent_credential",
    "terminate_process",
    "block_network_destination",
}

PROTECTED_PROCESS_NAMES = {
    "system",
    "init",
    "systemd",
    "lsass.exe",
    "csrss.exe",
    "wininit.exe",
    "smss.exe",
    "services.exe",
    "svchost.exe",
    "sshd",
    "kernel",
}


def validate_action_parameters(action_type: str, parameters: dict[str, Any]) -> None:
    """Enforce strict allowlists and reject unsafe or protected targets."""
    if action_type not in ALLOWED_ACTION_TYPES:
        raise ConflictError(f"Unsupported response action type: {action_type}")

    if action_type == "terminate_process":
        pid = parameters.get("pid")
        proc_name = str(parameters.get("process_name") or "").strip().lower()
        if not isinstance(pid, int) or pid <= 4:
            raise ConflictError("terminate_process requires integer pid > 4")
        if proc_name in PROTECTED_PROCESS_NAMES:
            raise AuthorizationError(
                f"Process '{proc_name}' is on the protected endpoint allowlist"
            )

    elif action_type == "quarantine_file":
        file_path = str(parameters.get("file_path") or "").strip()
        if len(file_path) < 3:
            raise ConflictError("quarantine_file requires a valid file_path")

    elif action_type == "block_network_destination":
        addr_raw = str(parameters.get("remote_address") or "").strip()
        try:
            ip = ipaddress.ip_address(addr_raw)
        except ValueError as exc:
            raise ConflictError("block_network_destination requires a valid IPv4/IPv6 address") from exc
        if ip.is_loopback or ip.is_unspecified:
            raise AuthorizationError("Cannot block loopback/unspecified control address")


async def request_response_action(
    db: AsyncSession,
    *,
    organization: Organization,
    endpoint: Endpoint,
    action_type: str,
    parameters: dict[str, Any],
    incident_id: uuid.UUID | None,
    timeout_seconds: int,
    actor_user_id: uuid.UUID,
    actor_email: str,
    ip_address: str | None = None,
) -> ResponseAction:
    """Create a response action adhering to organization policy mode."""
    validate_action_parameters(action_type, parameters)

    # Policy mode evaluation:
    # - monitor_only (default): all actions stay pending_approval and cannot execute until policy changes
    # - approval_required: all actions start pending_approval and require explicit approver
    # - policy_authorized: non-high-impact actions auto-approve; high-impact still require approval
    auto_approve = (
        organization.response_policy_mode == "policy_authorized"
        and action_type not in HIGH_IMPACT_ACTIONS
    )

    action = ResponseAction(
        organization_id=organization.id,
        endpoint_id=endpoint.id,
        incident_id=incident_id,
        requested_by_user_id=actor_user_id,
        approved_by_user_id=actor_user_id if auto_approve else None,
        action_type=action_type,
        parameters=parameters,
        status="approved" if auto_approve else "pending_approval",
        timeout_seconds=timeout_seconds,
    )
    db.add(action)
    await db.flush()

    await record_audit_event(
        db,
        action="response_action.requested",
        resource_type="response_action",
        resource_id=str(action.id),
        organization_id=organization.id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        ip_address=ip_address,
        details={
            "action_type": action_type,
            "endpoint_id": str(endpoint.id),
            "status": action.status,
            "policy_mode": organization.response_policy_mode,
        },
    )
    await db.commit()
    await db.refresh(action)
    return action


async def _apply_server_side_effect(
    db: AsyncSession, action: ResponseAction, endpoint: Endpoint
) -> None:
    """Apply immediate control-plane state changes for isolation or credential revocation."""
    if action.action_type == "isolate_endpoint":
        endpoint.is_isolated = True
        endpoint.status = "isolated"
    elif action.action_type == "unisolate_endpoint":
        endpoint.is_isolated = False
        endpoint.status = "online"
    elif action.action_type == "disable_agent_credential":
        creds = (
            await db.execute(
                select(AgentCredential).where(
                    AgentCredential.endpoint_id == endpoint.id,
                    AgentCredential.is_active.is_(True),
                )
            )
        ).scalars().all()
        now = datetime.now(UTC)
        for c in creds:
            c.is_active = False
            c.revoked_at = now
        endpoint.status = "offline"
        action.status = "completed"
        action.executed_at = now
        action.result_output = f"Disabled {len(creds)} active agent credential(s) on control plane."


async def approve_response_action(
    db: AsyncSession,
    *,
    action: ResponseAction,
    organization: Organization,
    actor_user_id: uuid.UUID,
    actor_email: str,
    ip_address: str | None = None,
) -> ResponseAction:
    """Approve a pending containment action if organization policy permits execution."""
    if organization.response_policy_mode == "monitor_only":
        raise AuthorizationError(
            "Organization response policy is 'monitor_only'. Switch to 'approval_required' or 'policy_authorized' to approve containment actions."
        )
    if action.status != "pending_approval":
        raise ConflictError(f"Action cannot be approved from status '{action.status}'")

    endpoint = (
        await db.execute(select(Endpoint).where(Endpoint.id == action.endpoint_id))
    ).scalar_one()

    action.status = "approved"
    action.approved_by_user_id = actor_user_id
    await _apply_server_side_effect(db, action, endpoint)

    await record_audit_event(
        db,
        action="response_action.approved",
        resource_type="response_action",
        resource_id=str(action.id),
        organization_id=organization.id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        ip_address=ip_address,
        details={"action_type": action.action_type, "status": action.status},
    )
    await db.commit()
    await db.refresh(action)
    return action


async def cancel_response_action(
    db: AsyncSession,
    *,
    action: ResponseAction,
    actor_user_id: uuid.UUID,
    actor_email: str,
    ip_address: str | None = None,
) -> ResponseAction:
    if action.status not in ("pending_approval", "approved"):
        raise ConflictError(f"Cannot cancel action in status '{action.status}'")
    action.status = "cancelled"
    await record_audit_event(
        db,
        action="response_action.cancelled",
        resource_type="response_action",
        resource_id=str(action.id),
        organization_id=action.organization_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        ip_address=ip_address,
    )
    await db.commit()
    await db.refresh(action)
    return action


async def get_pending_actions_for_agent(
    db: AsyncSession, *, endpoint_id: uuid.UUID
) -> list[ResponseAction]:
    """Fetch approved actions awaiting execution on the endpoint and mark them dispatched."""
    actions = (
        await db.execute(
            select(ResponseAction)
            .where(
                ResponseAction.endpoint_id == endpoint_id,
                ResponseAction.status == "approved",
            )
            .order_by(ResponseAction.created_at.asc())
        )
    ).scalars().all()
    for act in actions:
        act.status = "dispatched"
    await db.commit()
    return list(actions)


async def record_agent_action_result(
    db: AsyncSession,
    *,
    endpoint_id: uuid.UUID,
    action_id: uuid.UUID,
    succeeded: bool,
    result_output: str,
) -> ResponseAction:
    action = (
        await db.execute(
            select(ResponseAction).where(
                ResponseAction.id == action_id,
                ResponseAction.endpoint_id == endpoint_id,
            )
        )
    ).scalar_one_or_none()
    if action is None:
        raise NotFoundError("Response action not found for endpoint")
    action.status = "completed" if succeeded else "failed"
    action.result_output = result_output[:4000]
    action.executed_at = datetime.now(UTC)
    await db.commit()
    await db.refresh(action)
    return action
