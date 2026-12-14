"""Endpoint enrollment, heartbeat, revocation, and telemetry ingestion service."""

from datetime import UTC, datetime
import uuid

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ConflictError
from app.core.security import generate_opaque_token, hash_token
from app.models.endpoint import AgentCredential, Endpoint, EndpointHeartbeat
from app.models.organization import Organization
from app.models.telemetry import (
    FileTelemetry,
    NetworkTelemetry,
    ProcessTelemetry,
    SecurityEvent,
)
from app.schemas.endpoint import (
    AgentConfigOut,
    EndpointEnrollRequest,
    HeartbeatRequest,
)
from app.schemas.telemetry import (
    EventBatchIn,
    FilePayload,
    NetworkPayload,
    ProcessPayload,
)
from app.services.audit_service import record_audit_event


def _default_monitored_paths(os_name: str) -> list[str]:
    if os_name.lower().startswith("win"):
        return [
            r"C:\Windows\System32\drivers\etc",
            r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup",
        ]
    return ["/etc/cron.d", "/etc/systemd/system", "/etc/sudoers.d"]


def build_agent_config(endpoint: Endpoint) -> AgentConfigOut:
    return AgentConfigOut(
        heartbeat_interval_seconds=30,
        telemetry_interval_seconds=15,
        batch_size=50,
        monitored_paths=_default_monitored_paths(endpoint.os_name),
        is_isolated=endpoint.is_isolated,
    )


async def enroll_endpoint(
    db: AsyncSession,
    *,
    organization: Organization,
    payload: EndpointEnrollRequest,
    ip_address: str | None = None,
) -> tuple[Endpoint, AgentCredential, str]:
    """Enroll or re-enroll an endpoint and issue a fresh per-device secret."""
    hostname = payload.hostname.strip()
    existing = (
        await db.execute(
            select(Endpoint).where(
                Endpoint.organization_id == organization.id,
                Endpoint.hostname == hostname,
            )
        )
    ).scalar_one_or_none()

    if existing is None:
        current_count = (
            await db.execute(
                select(func.count())
                .select_from(Endpoint)
                .where(Endpoint.organization_id == organization.id)
            )
        ).scalar_one()
        if current_count >= organization.max_endpoints:
            raise ConflictError("Organization maximum endpoint quota reached")

        endpoint = Endpoint(
            organization_id=organization.id,
            hostname=hostname,
            os_name=payload.os_name.strip(),
            os_version=payload.os_version.strip(),
            architecture=payload.architecture.strip(),
            agent_version=payload.agent_version.strip(),
            ip_address=payload.ip_address or ip_address,
            status="online",
            last_heartbeat_at=datetime.now(UTC),
            tags=payload.tags,
        )
        db.add(endpoint)
        await db.flush()
    else:
        endpoint = existing
        endpoint.os_name = payload.os_name.strip()
        endpoint.os_version = payload.os_version.strip()
        endpoint.architecture = payload.architecture.strip()
        endpoint.agent_version = payload.agent_version.strip()
        endpoint.ip_address = payload.ip_address or ip_address or endpoint.ip_address
        endpoint.status = "online"
        endpoint.last_heartbeat_at = datetime.now(UTC)
        if payload.tags:
            endpoint.tags = payload.tags

        # Revoke prior active credentials on re-enrollment
        prior_creds = (
            await db.execute(
                select(AgentCredential).where(
                    AgentCredential.endpoint_id == endpoint.id,
                    AgentCredential.is_active.is_(True),
                )
            )
        ).scalars().all()
        now = datetime.now(UTC)
        for cred in prior_creds:
            cred.is_active = False
            cred.revoked_at = now

    raw_secret = f"agsec_{generate_opaque_token(32)}"
    cred = AgentCredential(
        endpoint_id=endpoint.id,
        organization_id=organization.id,
        credential_prefix=raw_secret[:14],
        secret_hash=hash_token(raw_secret),
        is_active=True,
    )
    db.add(cred)
    await db.flush()

    await record_audit_event(
        db,
        action="endpoint.enrolled",
        resource_type="endpoint",
        resource_id=str(endpoint.id),
        organization_id=organization.id,
        ip_address=ip_address,
        details={"hostname": endpoint.hostname, "os_name": endpoint.os_name},
    )
    await db.commit()
    await db.refresh(endpoint)
    await db.refresh(cred)
    return endpoint, cred, raw_secret


async def record_heartbeat(
    db: AsyncSession,
    *,
    endpoint: Endpoint,
    payload: HeartbeatRequest,
    remote_ip: str | None = None,
) -> EndpointHeartbeat:
    """Persist endpoint system health metrics and refresh online status."""
    now = payload.recorded_at or datetime.now(UTC)
    if now.tzinfo is None:
        now = now.replace(tzinfo=UTC)

    endpoint.last_heartbeat_at = datetime.now(UTC)
    endpoint.status = "isolated" if endpoint.is_isolated else "online"
    if payload.ip_address or remote_ip:
        endpoint.ip_address = payload.ip_address or remote_ip
    if payload.os_version:
        endpoint.os_version = payload.os_version
    if payload.agent_version:
        endpoint.agent_version = payload.agent_version

    hb = EndpointHeartbeat(
        endpoint_id=endpoint.id,
        organization_id=endpoint.organization_id,
        cpu_percent=payload.cpu_percent,
        memory_percent=payload.memory_percent,
        disk_percent=payload.disk_percent,
        logged_in_users=payload.logged_in_users,
        agent_health=payload.agent_health,
        recorded_at=now,
    )
    db.add(hb)
    await db.commit()
    await db.refresh(hb)
    return hb


async def revoke_endpoint_credentials(
    db: AsyncSession,
    *,
    endpoint: Endpoint,
    actor_user_id: uuid.UUID,
    actor_email: str,
    ip_address: str | None = None,
) -> int:
    """Revoke all active credentials for an endpoint (used for unenroll/compromise)."""
    creds = (
        await db.execute(
            select(AgentCredential).where(
                AgentCredential.endpoint_id == endpoint.id,
                AgentCredential.is_active.is_(True),
            )
        )
    ).scalars().all()
    now = datetime.now(UTC)
    for cred in creds:
        cred.is_active = False
        cred.revoked_at = now
    endpoint.status = "offline"

    await record_audit_event(
        db,
        action="endpoint.credentials_revoked",
        resource_type="endpoint",
        resource_id=str(endpoint.id),
        organization_id=endpoint.organization_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        ip_address=ip_address,
        details={"revoked_count": len(creds)},
    )
    await db.commit()
    return len(creds)


async def ingest_event_batch(
    db: AsyncSession,
    *,
    endpoint: Endpoint,
    batch: EventBatchIn,
) -> tuple[int, int, list[uuid.UUID]]:
    """Ingest telemetry events with replay-safe nonce deduplication and typed storage."""
    incoming_nonces = [ev.nonce for ev in batch.events]
    existing_nonces = set(
        (
            await db.execute(
                select(SecurityEvent.nonce).where(SecurityEvent.nonce.in_(incoming_nonces))
            )
        )
        .scalars()
        .all()
    )

    accepted = 0
    duplicates_skipped = 0
    accepted_ids: list[uuid.UUID] = []
    seen_in_batch: set[str] = set()
    received_at = datetime.now(UTC)

    for ev in batch.events:
        if ev.nonce in existing_nonces or ev.nonce in seen_in_batch:
            duplicates_skipped += 1
            continue
        seen_in_batch.add(ev.nonce)

        occurred_at = ev.occurred_at
        if occurred_at.tzinfo is None:
            occurred_at = occurred_at.replace(tzinfo=UTC)

        sec_event = SecurityEvent(
            organization_id=endpoint.organization_id,
            endpoint_id=endpoint.id,
            event_type=ev.event_type,
            severity=ev.severity,
            source=ev.source,
            nonce=ev.nonce,
            occurred_at=occurred_at,
            received_at=received_at,
            payload=ev.payload,
        )
        db.add(sec_event)
        await db.flush()

        if ev.event_type == "process":
            proc = ProcessPayload.model_validate(ev.payload)
            db.add(
                ProcessTelemetry(
                    organization_id=endpoint.organization_id,
                    endpoint_id=endpoint.id,
                    event_id=sec_event.id,
                    pid=proc.pid,
                    ppid=proc.ppid,
                    process_name=proc.process_name,
                    executable_path=proc.executable_path,
                    command_line=proc.command_line,
                    username=proc.username,
                    file_sha256=proc.file_sha256,
                    cpu_percent=proc.cpu_percent,
                    memory_percent=proc.memory_percent,
                    started_at=proc.started_at,
                    recorded_at=occurred_at,
                )
            )
        elif ev.event_type == "network":
            net = NetworkPayload.model_validate(ev.payload)
            db.add(
                NetworkTelemetry(
                    organization_id=endpoint.organization_id,
                    endpoint_id=endpoint.id,
                    event_id=sec_event.id,
                    pid=net.pid,
                    process_name=net.process_name,
                    protocol=net.protocol,
                    local_address=net.local_address,
                    local_port=net.local_port,
                    remote_address=net.remote_address,
                    remote_port=net.remote_port,
                    connection_state=net.connection_state,
                    recorded_at=occurred_at,
                )
            )
        elif ev.event_type == "file":
            f_ev = FilePayload.model_validate(ev.payload)
            db.add(
                FileTelemetry(
                    organization_id=endpoint.organization_id,
                    endpoint_id=endpoint.id,
                    event_id=sec_event.id,
                    action=f_ev.action,
                    file_path=f_ev.file_path,
                    previous_path=f_ev.previous_path,
                    file_sha256=f_ev.file_sha256,
                    file_size_bytes=f_ev.file_size_bytes,
                    recorded_at=occurred_at,
                )
            )

        accepted += 1
        accepted_ids.append(sec_event.id)

    await db.commit()
    return accepted, duplicates_skipped, accepted_ids
