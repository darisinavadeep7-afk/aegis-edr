"""Deterministic rule-based threat detection engine mapped to MITRE ATT&CK."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
import re
from typing import Any
import uuid

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.detection import DetectionRule, ThreatIndicator
from app.models.telemetry import SecurityEvent

TEMP_DIR_MARKERS = ("\\temp\\", "\\appdata\\local\\temp\\", "/tmp/", "/dev/shm/", "/var/tmp/")
SCRIPT_INTERPRETERS = {"powershell.exe", "pwsh.exe", "pwsh", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "bash", "sh"}
OFFICE_OR_BROWSER_PARENTS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrord32.exe", "chrome.exe", "msedge.exe", "firefox.exe"}
ENCODED_CMD_PATTERNS = re.compile(
    r"(-encodedcommand|-enc\s+|invoke-expression|\biex\b|frombase64string|curl\s+.*\|\s*(sh|bash)|wget\s+.*\|\s*(sh|bash))",
    re.IGNORECASE,
)
PRIV_ESC_CMD_PATTERNS = re.compile(
    r"(net\s+localgroup\s+administrators|sudoers|chmod\s+\+s|whoami\s+/priv|vssadmin\s+delete\s+shadows|bcdedit\s+/set)",
    re.IGNORECASE,
)
SUSPICIOUS_C2_PORTS = {4444, 5555, 6666, 6667, 1337, 31337, 9001}

BUILTIN_RULES: list[dict[str, Any]] = [
    {
        "name": "Suspicious Encoded or Obfuscated Script Execution",
        "category": "execution",
        "severity": "high",
        "mitre_tactic": "Execution",
        "mitre_technique_id": "T1059",
        "mitre_technique_name": "Command and Scripting Interpreter",
        "description": "Detects encoded PowerShell flags, Invoke-Expression, or piped remote shell execution.",
        "rule_logic": {"rule_key": "encoded_script_exec", "base_score": 72, "confidence": 0.88},
    },
    {
        "name": "Suspicious Parent-Child Process Chain",
        "category": "execution",
        "severity": "high",
        "mitre_tactic": "Execution",
        "mitre_technique_id": "T1204",
        "mitre_technique_name": "User Execution",
        "description": "Detects office or browser applications spawning command shells or scripting engines.",
        "rule_logic": {"rule_key": "suspicious_parent_child", "base_score": 74, "confidence": 0.85},
    },
    {
        "name": "Execution from Temporary or Staging Directory",
        "category": "defense_evasion",
        "severity": "medium",
        "mitre_tactic": "Defense Evasion",
        "mitre_technique_id": "T1036",
        "mitre_technique_name": "Masquerading",
        "description": "Detects processes executing binaries from Temp, /tmp, /dev/shm, or /var/tmp.",
        "rule_logic": {"rule_key": "temp_dir_execution", "base_score": 52, "confidence": 0.72},
    },
    {
        "name": "Unauthorized Persistence Modification",
        "category": "persistence",
        "severity": "high",
        "mitre_tactic": "Persistence",
        "mitre_technique_id": "T1547",
        "mitre_technique_name": "Boot or Logon Autostart Execution",
        "description": "Detects modifications to Windows Run keys, cron.d, or systemd service units.",
        "rule_logic": {"rule_key": "persistence_modification", "base_score": 68, "confidence": 0.82},
    },
    {
        "name": "Privilege Escalation or Recon Indicator",
        "category": "privilege_escalation",
        "severity": "high",
        "mitre_tactic": "Privilege Escalation",
        "mitre_technique_id": "T1548",
        "mitre_technique_name": "Abuse Elevation Control Mechanism",
        "description": "Detects privilege escalation commands, shadow copy deletion, or repeated auth failures.",
        "rule_logic": {"rule_key": "privilege_escalation_indicator", "base_score": 75, "confidence": 0.84},
    },
    {
        "name": "Suspicious Outbound Network Port Connection",
        "category": "command_and_control",
        "severity": "high",
        "mitre_tactic": "Command and Control",
        "mitre_technique_id": "T1071",
        "mitre_technique_name": "Application Layer Protocol",
        "description": "Detects outbound external connections to commonly abused C2/reverse-shell ports.",
        "rule_logic": {"rule_key": "suspicious_outbound_port", "base_score": 66, "confidence": 0.78},
    },
    {
        "name": "Known Malicious Indicator Match",
        "category": "malware",
        "severity": "critical",
        "mitre_tactic": "Execution",
        "mitre_technique_id": "T1204",
        "mitre_technique_name": "User Execution",
        "description": "Matches observed file SHA-256 or remote IP against verified ThreatIndicator records.",
        "rule_logic": {"rule_key": "threat_intel_match", "base_score": 90, "confidence": 0.96},
    },
    {
        "name": "Rapid Mass File Modification Burst",
        "category": "impact",
        "severity": "high",
        "mitre_tactic": "Impact",
        "mitre_technique_id": "T1486",
        "mitre_technique_name": "Data Encrypted for Impact",
        "description": "Detects high-frequency file writes or modifications indicative of destructive or ransomware activity.",
        "rule_logic": {"rule_key": "mass_file_modification", "base_score": 78, "confidence": 0.82},
    },
]


@dataclass
class RuleMatch:
    rule: DetectionRule
    event: SecurityEvent
    base_score: int
    confidence: float
    explanation: str
    evidence: dict[str, Any]
    recommended_action: str


async def seed_detection_rules(db: AsyncSession) -> None:
    """Idempotently seed built-in global detection rules."""
    existing_names = set(
        (
            await db.execute(
                select(DetectionRule.name).where(DetectionRule.organization_id.is_(None))
            )
        )
        .scalars()
        .all()
    )
    for spec in BUILTIN_RULES:
        if spec["name"] not in existing_names:
            db.add(DetectionRule(organization_id=None, **spec))
    await db.flush()


async def evaluate_rules_for_events(
    db: AsyncSession,
    *,
    organization_id: uuid.UUID,
    endpoint_id: uuid.UUID,
    events: list[SecurityEvent],
) -> list[RuleMatch]:
    """Evaluate enabled deterministic detection rules against newly ingested events."""
    rules = (
        await db.execute(
            select(DetectionRule).where(
                DetectionRule.is_enabled.is_(True),
                (DetectionRule.organization_id.is_(None))
                | (DetectionRule.organization_id == organization_id),
            )
        )
    ).scalars().all()

    rule_by_key: dict[str, DetectionRule] = {}
    for r in rules:
        key = (r.rule_logic or {}).get("rule_key")
        if key:
            rule_by_key[key] = r

    # Pre-fetch verified threat indicators for hash/IP lookups
    hashes_to_check: set[str] = set()
    ips_to_check: set[str] = set()
    for ev in events:
        payload = ev.payload or {}
        if payload.get("file_sha256"):
            hashes_to_check.add(str(payload["file_sha256"]).lower())
        if payload.get("remote_address"):
            ips_to_check.add(str(payload["remote_address"]))

    matched_indicators: dict[str, ThreatIndicator] = {}
    if hashes_to_check or ips_to_check:
        candidates = hashes_to_check | ips_to_check
        ind_rows = (
            await db.execute(
                select(ThreatIndicator).where(
                    ThreatIndicator.indicator_value.in_(candidates),
                    (ThreatIndicator.organization_id.is_(None))
                    | (ThreatIndicator.organization_id == organization_id),
                )
            )
        ).scalars().all()
        for ind in ind_rows:
            matched_indicators[ind.indicator_value.lower()] = ind

    # Check recent auth failures and file event bursts in 60s window
    window_start = datetime.now(UTC) - timedelta(seconds=60)
    recent_file_count = (
        await db.execute(
            select(func.count())
            .select_from(SecurityEvent)
            .where(
                SecurityEvent.endpoint_id == endpoint_id,
                SecurityEvent.event_type == "file",
                SecurityEvent.occurred_at >= window_start,
            )
        )
    ).scalar_one()

    recent_auth_failures = 0
    for ev in events:
        if ev.event_type == "security" and (ev.payload or {}).get("category") == "auth_failure":
            recent_auth_failures += 1

    matches: list[RuleMatch] = []

    def _add_match(
        rule_key: str,
        event: SecurityEvent,
        explanation: str,
        evidence: dict[str, Any],
        recommended_action: str,
    ) -> None:
        rule = rule_by_key.get(rule_key)
        if rule is None:
            return
        logic = rule.rule_logic or {}
        matches.append(
            RuleMatch(
                rule=rule,
                event=event,
                base_score=int(logic.get("base_score", 60)),
                confidence=float(logic.get("confidence", 0.8)),
                explanation=explanation,
                evidence={
                    **evidence,
                    "mitre_tactic": rule.mitre_tactic,
                    "mitre_technique_id": rule.mitre_technique_id,
                    "mitre_technique_name": rule.mitre_technique_name,
                },
                recommended_action=recommended_action,
            )
        )

    mass_file_triggered = False

    for ev in events:
        payload = ev.payload or {}

        # 1. Threat intelligence match (hashes or IPs)
        sha = str(payload.get("file_sha256") or "").lower()
        remote_ip = str(payload.get("remote_address") or "").lower()
        if sha and sha in matched_indicators:
            ind = matched_indicators[sha]
            _add_match(
                "threat_intel_match",
                ev,
                f"Observed file SHA-256 {sha[:16]}... matched verified threat intelligence ({ind.source}).",
                {"indicator": sha, "indicator_type": ind.indicator_type, "source": ind.source},
                "quarantine_file_and_investigate",
            )
        elif remote_ip and remote_ip in matched_indicators:
            ind = matched_indicators[remote_ip]
            _add_match(
                "threat_intel_match",
                ev,
                f"Connection to {remote_ip} matched verified threat intelligence ({ind.source}).",
                {"indicator": remote_ip, "indicator_type": ind.indicator_type, "source": ind.source},
                "block_destination_and_investigate",
            )

        if ev.event_type == "process":
            proc_name = str(payload.get("process_name") or "").lower()
            cmdline = str(payload.get("command_line") or "")
            exe_path = str(payload.get("executable_path") or "").lower()
            ancestry = payload.get("ancestry") or []

            if ENCODED_CMD_PATTERNS.search(cmdline):
                _add_match(
                    "encoded_script_exec",
                    ev,
                    f"Process '{proc_name}' executed suspicious encoded/obfuscated command line.",
                    {"pid": payload.get("pid"), "process_name": proc_name, "command_line": cmdline[:512]},
                    "inspect_process_and_command_line",
                )

            if PRIV_ESC_CMD_PATTERNS.search(cmdline):
                _add_match(
                    "privilege_escalation_indicator",
                    ev,
                    f"Process '{proc_name}' executed privilege-escalation or tamper-related command.",
                    {"pid": payload.get("pid"), "process_name": proc_name, "command_line": cmdline[:512]},
                    "review_user_privileges_and_process_tree",
                )

            if proc_name in SCRIPT_INTERPRETERS and ancestry:
                parent_name = str(ancestry[0].get("name") or "").lower()
                if parent_name in OFFICE_OR_BROWSER_PARENTS:
                    _add_match(
                        "suspicious_parent_child",
                        ev,
                        f"Parent '{parent_name}' spawned script/shell child '{proc_name}'.",
                        {"parent": parent_name, "child": proc_name, "pid": payload.get("pid")},
                        "investigate_parent_document_or_download",
                    )

            if exe_path and any(marker in exe_path for marker in TEMP_DIR_MARKERS):
                _add_match(
                    "temp_dir_execution",
                    ev,
                    f"Binary '{proc_name}' executed from temporary directory '{exe_path}'.",
                    {"pid": payload.get("pid"), "executable_path": exe_path},
                    "verify_binary_hash_and_origin",
                )

        elif ev.event_type == "network":
            r_port = payload.get("remote_port")
            is_ext = bool(payload.get("is_external"))
            if is_ext and r_port in SUSPICIOUS_C2_PORTS:
                _add_match(
                    "suspicious_outbound_port",
                    ev,
                    f"Process '{payload.get('process_name')}' initiated outbound connection to {payload.get('remote_address')}:{r_port}.",
                    {
                        "pid": payload.get("pid"),
                        "process_name": payload.get("process_name"),
                        "remote_address": payload.get("remote_address"),
                        "remote_port": r_port,
                    },
                    "inspect_network_socket_and_process",
                )

        elif ev.event_type == "file":
            if not mass_file_triggered and recent_file_count >= 25:
                mass_file_triggered = True
                _add_match(
                    "mass_file_modification",
                    ev,
                    f"High-frequency file modification burst detected ({recent_file_count} events within 60s).",
                    {"file_events_60s": recent_file_count, "sample_path": payload.get("file_path")},
                    "investigate_process_file_writes",
                )

        elif ev.event_type == "security":
            category = payload.get("category")
            if category == "persistence_change":
                _add_match(
                    "persistence_modification",
                    ev,
                    f"Startup or persistence mechanism modified via {ev.source}.",
                    payload,
                    "audit_startup_entry_and_revert_if_unauthorized",
                )
            elif category == "auth_failure" and recent_auth_failures >= 5:
                recent_auth_failures = 0
                _add_match(
                    "privilege_escalation_indicator",
                    ev,
                    "Burst of authentication failures detected on endpoint.",
                    {"auth_failures_in_batch": 5, "sample": payload},
                    "review_auth_logs_and_source_ips",
                )

    return matches
