"""Version-controlled MITRE ATT&CK Enterprise v16.1 reference catalog for AegisEDR."""

MITRE_ATTACK_VERSION = "16.1"

MITRE_TECHNIQUES: list[dict[str, str]] = [
    {"id": "T1059", "name": "Command and Scripting Interpreter", "tactic": "Execution"},
    {"id": "T1204", "name": "User Execution", "tactic": "Execution"},
    {"id": "T1547", "name": "Boot or Logon Autostart Execution", "tactic": "Persistence"},
    {"id": "T1053", "name": "Scheduled Task/Job", "tactic": "Persistence"},
    {"id": "T1548", "name": "Abuse Elevation Control Mechanism", "tactic": "Privilege Escalation"},
    {"id": "T1110", "name": "Brute Force", "tactic": "Credential Access"},
    {"id": "T1036", "name": "Masquerading", "tactic": "Defense Evasion"},
    {"id": "T1082", "name": "System Information Discovery", "tactic": "Discovery"},
    {"id": "T1087", "name": "Account Discovery", "tactic": "Discovery"},
    {"id": "T1105", "name": "Ingress Tool Transfer", "tactic": "Command and Control"},
    {"id": "T1071", "name": "Application Layer Protocol", "tactic": "Command and Control"},
    {"id": "T1041", "name": "Exfiltration Over C2 Channel", "tactic": "Exfiltration"},
    {"id": "T1486", "name": "Data Encrypted for Impact", "tactic": "Impact"},
]
