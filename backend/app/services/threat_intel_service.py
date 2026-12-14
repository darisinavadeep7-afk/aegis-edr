"""Threat intelligence, STIX 2.1 ingestion, network beacon analysis, and MITRE ATT&CK coverage."""

from collections import defaultdict
from datetime import UTC, datetime, timedelta
import ipaddress
import math
import re
from typing import Any
import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.data.mitre_attack_v16 import MITRE_ATTACK_VERSION, MITRE_TECHNIQUES
from app.models.detection import DetectionResult, DetectionRule, ThreatIndicator
from app.models.telemetry import NetworkTelemetry

_STIX_PATTERNS = [
    (re.compile(r"\[ipv4-addr:value\s*=\s*'([^']+)'\]", re.IGNORECASE), "ip"),
    (re.compile(r"\[domain-name:value\s*=\s*'([^']+)'\]", re.IGNORECASE), "domain"),
    (re.compile(r"\[file:hashes\.'SHA-256'\s*=\s*'([a-fA-F0-9]{64})'\]", re.IGNORECASE), "sha256"),
    (re.compile(r"\[url:value\s*=\s*'([^']+)'\]", re.IGNORECASE), "url"),
]


def _is_external_ip(addr: str | None) -> bool:
    if not addr:
        return False
    try:
        ip = ipaddress.ip_address(addr.split("%")[0])
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast)
    except ValueError:
        return False


async def upsert_indicator(
    db: AsyncSession,
    *,
    organization_id: uuid.UUID | None,
    indicator_value: str,
    indicator_type: str,
    source: str,
    is_verified_intel: bool,
    confidence: float,
    expires_at: datetime | None = None,
) -> ThreatIndicator:
    val = indicator_value.strip().lower()
    now = datetime.now(UTC)

    existing = (
        await db.execute(
            select(ThreatIndicator).where(
                ThreatIndicator.indicator_value == val,
                ThreatIndicator.indicator_type == indicator_type,
                ThreatIndicator.organization_id == organization_id,
            )
        )
    ).scalar_one_or_none()

    if existing:
        existing.last_seen_at = now
        existing.confidence = max(existing.confidence, confidence)
        existing.is_verified_intel = existing.is_verified_intel or is_verified_intel
        if expires_at is not None:
            existing.expires_at = expires_at
        await db.flush()
        return existing

    ind = ThreatIndicator(
        organization_id=organization_id,
        indicator_value=val,
        indicator_type=indicator_type,
        source=source.strip(),
        is_verified_intel=is_verified_intel,
        confidence=confidence,
        first_seen_at=now,
        last_seen_at=now,
        expires_at=expires_at,
    )
    db.add(ind)
    await db.flush()
    return ind


async def import_stix_bundle(
    db: AsyncSession,
    *,
    organization_id: uuid.UUID,
    bundle: dict[str, Any],
    source_name: str = "STIX-2.1-Import",
) -> dict[str, int]:
    """Parse STIX 2.1 indicator objects and persist them to ThreatIndicator."""
    objects = bundle.get("objects")
    if not isinstance(objects, list):
        return {"imported": 0, "skipped": 0}

    imported = 0
    skipped = 0
    for obj in objects:
        if not isinstance(obj, dict) or obj.get("type") != "indicator":
            continue
        pattern = str(obj.get("pattern") or "")
        confidence = float(obj.get("confidence", 80)) / 100.0
        confidence = max(0.1, min(1.0, confidence))
        valid_until = None
        if obj.get("valid_until"):
            try:
                valid_until = datetime.fromisoformat(
                    str(obj["valid_until"]).replace("Z", "+00:00")
                )
            except ValueError:
                valid_until = None

        matched = False
        for regex, ind_type in _STIX_PATTERNS:
            m = regex.search(pattern)
            if m:
                await upsert_indicator(
                    db,
                    organization_id=organization_id,
                    indicator_value=m.group(1),
                    indicator_type=ind_type,
                    source=source_name,
                    is_verified_intel=True,
                    confidence=confidence,
                    expires_at=valid_until,
                )
                imported += 1
                matched = True
                break
        if not matched:
            skipped += 1

    await db.commit()
    return {"imported": imported, "skipped": skipped}


async def analyze_network_threats(
    db: AsyncSession, *, organization_id: uuid.UUID, window_hours: int = 24
) -> dict[str, Any]:
    """Inspect NetworkTelemetry for malicious IP hits, external destinations, and beacon periodicity."""
    cutoff = datetime.now(UTC) - timedelta(hours=window_hours)
    conns = (
        await db.execute(
            select(NetworkTelemetry)
            .where(
                NetworkTelemetry.organization_id == organization_id,
                NetworkTelemetry.recorded_at >= cutoff,
            )
            .order_by(NetworkTelemetry.recorded_at.asc())
            .limit(2000)
        )
    ).scalars().all()

    ext_ips = {c.remote_address for c in conns if _is_external_ip(c.remote_address)}
    intel_hits: dict[str, ThreatIndicator] = {}
    if ext_ips:
        inds = (
            await db.execute(
                select(ThreatIndicator).where(
                    ThreatIndicator.indicator_type == "ip",
                    ThreatIndicator.indicator_value.in_({ip.lower() for ip in ext_ips if ip}),
                    (ThreatIndicator.organization_id.is_(None))
                    | (ThreatIndicator.organization_id == organization_id),
                )
            )
        ).scalars().all()
        for ind in inds:
            intel_hits[ind.indicator_value.lower()] = ind

    # Group connections by (endpoint_id, remote_address, remote_port) for beacon interval analysis
    grouped: dict[tuple[str, str, int | None], list[NetworkTelemetry]] = defaultdict(list)
    for c in conns:
        if c.remote_address and _is_external_ip(c.remote_address):
            grouped[(str(c.endpoint_id), c.remote_address, c.remote_port)].append(c)

    beacon_candidates = []
    malicious_connections = []
    destination_summary = []

    for (ep_id, rem_ip, rem_port), rows in grouped.items():
        ind = intel_hits.get(rem_ip.lower())
        if ind:
            malicious_connections.append(
                {
                    "endpoint_id": ep_id,
                    "remote_address": rem_ip,
                    "remote_port": rem_port,
                    "process_name": rows[-1].process_name,
                    "source": ind.source,
                    "confidence": ind.confidence,
                    "connection_count": len(rows),
                }
            )

        # Beacon periodicity: >= 4 connections with low interval coefficient of variation (CV <= 0.25)
        if len(rows) >= 4:
            timestamps = [
                (r.recorded_at if r.recorded_at.tzinfo else r.recorded_at.replace(tzinfo=UTC)).timestamp()
                for r in rows
            ]
            deltas = [timestamps[i + 1] - timestamps[i] for i in range(len(timestamps) - 1)]
            deltas = [d for d in deltas if d > 0]
            if len(deltas) >= 3:
                mean_d = sum(deltas) / len(deltas)
                std_d = math.sqrt(sum((d - mean_d) ** 2 for d in deltas) / len(deltas))
                cv = std_d / max(mean_d, 1e-3)
                if cv <= 0.25 and mean_d >= 1.0:
                    beacon_candidates.append(
                        {
                            "endpoint_id": ep_id,
                            "remote_address": rem_ip,
                            "remote_port": rem_port,
                            "process_name": rows[-1].process_name,
                            "sample_count": len(rows),
                            "mean_interval_seconds": round(mean_d, 2),
                            "jitter_cv": round(cv, 3),
                        }
                    )

        destination_summary.append(
            {
                "endpoint_id": ep_id,
                "remote_address": rem_ip,
                "remote_port": rem_port,
                "process_name": rows[-1].process_name,
                "connection_count": len(rows),
                "known_malicious": ind is not None,
            }
        )

    destination_summary.sort(key=lambda x: x["connection_count"], reverse=True)
    return {
        "window_hours": window_hours,
        "total_connections_analyzed": len(conns),
        "external_destinations_count": len(destination_summary),
        "malicious_connections": malicious_connections,
        "beacon_candidates": beacon_candidates,
        "top_external_destinations": destination_summary[:25],
    }


async def get_mitre_coverage(
    db: AsyncSession, *, organization_id: uuid.UUID
) -> dict[str, Any]:
    """Build MITRE ATT&CK coverage dashboard backed by documented DetectionRules and live detections."""
    rules = (
        await db.execute(
            select(DetectionRule).where(
                (DetectionRule.organization_id.is_(None))
                | (DetectionRule.organization_id == organization_id)
            )
        )
    ).scalars().all()

    detections = (
        await db.execute(
            select(DetectionResult).where(
                DetectionResult.organization_id == organization_id
            )
        )
    ).scalars().all()

    rules_by_tech: dict[str, list[DetectionRule]] = defaultdict(list)
    for r in rules:
        # Only map rules that have an explicit documented behavioral description
        if r.mitre_technique_id and r.description.strip():
            rules_by_tech[r.mitre_technique_id].append(r)

    det_counts_by_tech: dict[str, int] = defaultdict(int)
    for d in detections:
        tech_id = (d.evidence or {}).get("mitre_technique_id")
        if tech_id:
            det_counts_by_tech[str(tech_id)] += 1

    matrix = []
    covered_count = 0
    for tech in MITRE_TECHNIQUES:
        mapped_rules = rules_by_tech.get(tech["id"], [])
        enabled_rules = [r for r in mapped_rules if r.is_enabled]
        if enabled_rules:
            covered_count += 1
        matrix.append(
            {
                "technique_id": tech["id"],
                "technique_name": tech["name"],
                "tactic": tech["tactic"],
                "covered": len(enabled_rules) > 0,
                "rules": [
                    {
                        "id": str(r.id),
                        "name": r.name,
                        "severity": r.severity,
                        "is_enabled": r.is_enabled,
                        "behavioral_reason": r.description,
                    }
                    for r in mapped_rules
                ],
                "detection_count": det_counts_by_tech.get(tech["id"], 0),
            }
        )

    return {
        "attack_version": MITRE_ATTACK_VERSION,
        "total_techniques": len(MITRE_TECHNIQUES),
        "covered_techniques": covered_count,
        "coverage_percent": round((covered_count / len(MITRE_TECHNIQUES)) * 100, 1),
        "techniques": matrix,
    }
