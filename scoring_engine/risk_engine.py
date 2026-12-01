"""
Risk Scoring Engine
formula: 0.4×XGB + 0.3×IF + 0.2×asset + 0.1×threat_intel
"""

# ── asset criticality map ────────────────────────────────────────────────────
ASSET_CRITICALITY = {
    "domain_controller": 1.0,
    "database_server":   1.0,
    "app_server":        0.8,
    "web_server":        0.8,
    "workstation":       0.4,
    "guest":             0.1,
}

# ── MITRE ATT&CK tag map (label → tag) ──────────────────────────────────────
MITRE_TAGS = {
    # server / endpoint
    "SSHBruteForce":        "T1110 - Brute Force",
    "PrivilegeEscalation":  "T1068 - Exploitation for Privilege Escalation",
    "LateralMovement":      "T1021 - Remote Services",
    "Exfiltration":         "T1041 - Exfiltration Over C2 Channel",
    "Persistence":          "T1053 - Scheduled Task/Job",
    "CommandAndControl":    "T1071 - Application Layer Protocol",
    "DefenseEvasion":       "T1562 - Impair Defenses",
    # network
    "DDoS":                 "T1498 - Network Denial of Service",
    "PortScan":             "T1046 - Network Service Discovery",
    "FTP-Patator":          "T1110 - Brute Force",
    "SSH-Patator":          "T1110 - Brute Force",
    "DoS":                  "T1499 - Endpoint Denial of Service",
    "Exploits":             "T1203 - Exploitation for Client Execution",
    "Backdoor":             "T1543 - Create or Modify System Process",
    "Reconnaissance":       "T1595 - Active Scanning",
    "Fuzzers":              "T1190 - Exploit Public-Facing Application",
    "Shellcode":            "T1055 - Process Injection",
    "Worms":                "T1210 - Exploitation of Remote Services",
    # database
    "SQL_INJECTION":        "T1190 - Exploit Public-Facing Application",
    "BULK_EXPORT":          "T1048 - Exfiltration Over Alternative Protocol",
    "OFF_HOURS_ACCESS":     "T1078 - Valid Accounts",
    "DB_BRUTE_FORCE":       "T1110 - Brute Force",
    "SCHEMA_DESTRUCTION":   "T1485 - Data Destruction",
    "GENERIC_ANOMALY":      "T1499 - Endpoint Denial of Service",
    # application
    "API_ABUSE":            "T1190 - Exploit Public-Facing Application",
    "AUTH_BYPASS":          "T1078 - Valid Accounts",
    "SESSION_HIJACK":       "T1539 - Steal Web Session Cookie",
    "SENSITIVE_DATA":       "T1213 - Data from Information Repositories",
    "ERROR_RATE_SPIKE":     "T1499 - Endpoint Denial of Service",
    # benign / unknown
    "BENIGN":               None,
    "NORMAL":               None,
}

ACTION_MAP = {
    "ESCALATE":  (0.8, 1.01),
    "ELEVATED":  (0.6, 0.8),
    "LOG":       (0.4, 0.6),
    "DISCARD":   (0.0, 0.4),
}


def get_asset_score(asset_type: str) -> float:
    return ASSET_CRITICALITY.get(asset_type.lower().replace(" ", "_"), 0.5)


def get_threat_intel_score(threat_intel: str) -> float:
    mapping = {
        "abuseipdb": 1.0,
        "new_domain": 0.5,
        "clean": 0.0,
        "none": 0.0,
    }
    return mapping.get(threat_intel.lower(), 0.0)


def compute_risk(
    xgb_score: float,
    if_score: float,
    asset_type: str,
    threat_intel: str = "none",
) -> float:
    asset = get_asset_score(asset_type)
    ti    = get_threat_intel_score(threat_intel)
    raw   = (0.4 * xgb_score) + (0.3 * if_score) + (0.2 * asset) + (0.1 * ti)
    return round(min(raw, 1.0), 4)


def get_action(risk: float) -> tuple[str, bool]:
    if risk >= 0.8:
        return "ESCALATE", True
    elif risk >= 0.6:
        return "ELEVATED", False
    elif risk >= 0.4:
        return "LOG", False
    else:
        return "DISCARD", False


def get_mitre(label: str) -> str:
    return MITRE_TAGS.get(label, "T1059 - Command and Scripting Interpreter")
