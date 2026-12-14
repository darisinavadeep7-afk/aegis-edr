"""OpenSearch indexing and tenant-scoped threat hunting search service."""

import logging
from typing import Any
import uuid

from opensearchpy import OpenSearch, OpenSearchException
from sqlalchemy import String, cast, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.models.telemetry import SecurityEvent

logger = logging.getLogger(__name__)


def _get_opensearch_client() -> OpenSearch | None:
    settings = get_settings()
    if not settings.opensearch_enabled:
        return None
    return OpenSearch(hosts=[settings.opensearch_url], timeout=3)


def index_events_to_opensearch(
    organization_id: uuid.UUID, events: list[SecurityEvent]
) -> int:
    """Index ingested events into OpenSearch when enabled; fail safely if unavailable."""
    client = _get_opensearch_client()
    if client is None or not events:
        return 0

    index_name = f"aegis-events-{organization_id}"
    indexed = 0
    try:
        for ev in events:
            doc = {
                "event_id": str(ev.id),
                "organization_id": str(ev.organization_id),
                "endpoint_id": str(ev.endpoint_id),
                "event_type": ev.event_type,
                "severity": ev.severity,
                "source": ev.source,
                "occurred_at": ev.occurred_at.isoformat(),
                "payload": ev.payload,
            }
            client.index(index=index_name, id=str(ev.id), body=doc)
            indexed += 1
    except OpenSearchException as exc:
        logger.warning("OpenSearch indexing skipped due to connection/index error: %s", exc)
    return indexed


async def hunt_security_events(
    db: AsyncSession,
    *,
    organization_id: uuid.UUID,
    query: str | None = None,
    event_type: str | None = None,
    severity: str | None = None,
    endpoint_id: uuid.UUID | None = None,
    limit: int = 100,
    offset: int = 0,
) -> dict[str, Any]:
    """Search security events via OpenSearch when enabled, falling back cleanly to SQL."""
    settings = get_settings()
    if settings.opensearch_enabled:
        client = _get_opensearch_client()
        if client is not None:
            index_name = f"aegis-events-{organization_id}"
            must_clauses: list[dict[str, Any]] = [
                {"term": {"organization_id.keyword": str(organization_id)}}
            ]
            if event_type:
                must_clauses.append({"term": {"event_type.keyword": event_type}})
            if severity:
                must_clauses.append({"term": {"severity.keyword": severity}})
            if endpoint_id:
                must_clauses.append({"term": {"endpoint_id.keyword": str(endpoint_id)}})
            if query:
                must_clauses.append(
                    {
                        "query_string": {
                            "query": query,
                            "default_operator": "AND",
                        }
                    }
                )
            try:
                res = client.search(
                    index=index_name,
                    body={
                        "from": offset,
                        "size": limit,
                        "sort": [{"occurred_at": {"order": "desc"}}],
                        "query": {"bool": {"must": must_clauses}},
                    },
                )
                hits = [h["_source"] for h in res.get("hits", {}).get("hits", [])]
                return {"backend": "opensearch", "results": hits}
            except OpenSearchException as exc:
                logger.warning("OpenSearch query fallback to SQL: %s", exc)

    stmt = (
        select(SecurityEvent)
        .where(SecurityEvent.organization_id == organization_id)
        .order_by(SecurityEvent.occurred_at.desc())
        .limit(limit)
        .offset(offset)
    )
    if event_type:
        stmt = stmt.where(SecurityEvent.event_type == event_type)
    if severity:
        stmt = stmt.where(SecurityEvent.severity == severity)
    if endpoint_id:
        stmt = stmt.where(SecurityEvent.endpoint_id == endpoint_id)
    if query and query.strip():
        pattern = f"%{query.strip()}%"
        stmt = stmt.where(
            or_(
                SecurityEvent.source.ilike(pattern),
                SecurityEvent.event_type.ilike(pattern),
                cast(SecurityEvent.payload, String).ilike(pattern),
            )
        )

    rows = (await db.execute(stmt)).scalars().all()
    return {
        "backend": "database",
        "results": [
            {
                "id": str(r.id),
                "organization_id": str(r.organization_id),
                "endpoint_id": str(r.endpoint_id),
                "event_type": r.event_type,
                "severity": r.severity,
                "source": r.source,
                "occurred_at": r.occurred_at.isoformat(),
                "payload": r.payload,
            }
            for r in rows
        ],
    }
