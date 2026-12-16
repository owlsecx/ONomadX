from __future__ import annotations

from typing import Dict, List

from .colour_design_system import C, color

# ═══════════════════════════════════════════════════════════════
# FINDING MODEL
# ═══════════════════════════════════════════════════════════════


SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info"]

_SEV_RANK: Dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, "none": 99}

_SEV_PENALTY: Dict[str, int] = {
    "critical": 25, "high": 12, "medium": 6, "low": 2, "info": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]", "low": "[~]", "info": "[i]",
}

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

CATEGORIES: Dict[str, str] = {
    "acl": "ACL & Authentication", "tls": "TLS / mTLS", "gossip": "Gossip Encryption",
    "network": "Network Exposure", "cluster": "Cluster Topology", "driver": "Task Drivers",
    "volume": "Host Volumes & Mounts", "task": "Task Isolation", "image": "Image Supply Chain",
    "resources": "Resource Limits", "template": "Templates", "artifact": "Artifacts & Fetching",
    "vault": "Vault Integration", "policy": "ACL Policies", "secrets": "Secrets Exposure",
    "perms": "File Permissions", "logging": "Logging, Audit & Debug", "parse": "Parsing",
}

ATTACK: Dict[str, str] = {
    "T1078":     "Valid Accounts", "T1078.001": "Valid Accounts: Default Accounts",
    "T1040":     "Network Sniffing", "T1557":     "Adversary-in-the-Middle",
    "T1046":     "Network Service Discovery", "T1082":     "System Information Discovery",
    "T1190":     "Exploit Public-Facing Application", "T1189":     "Drive-by Compromise",
    "T1610":     "Deploy Container", "T1611":     "Escape to Host",
    "T1609":     "Container Administration Command", "T1613":     "Container and Resource Discovery",
    "T1552.001": "Unsecured Credentials: Credentials In Files", "T1552.004": "Unsecured Credentials: Private Keys",
    "T1552.007": "Unsecured Credentials: Container API", "T1528":     "Steal Application Access Token",
    "T1525":     "Implant Internal Image", "T1499":     "Endpoint Denial of Service",
    "T1105":     "Ingress Tool Transfer", "T1195.002": "Supply Chain Compromise: Software Supply Chain",
    "T1068":     "Exploitation for Privilege Escalation", "T1574":     "Hijack Execution Flow",
    "T1562.001": "Impair Defenses: Disable or Modify Tools", "T1562.006": "Impair Defenses: Indicator Blocking",
    "T1059.004": "Command and Scripting Interpreter: Unix Shell", "T1098":     "Account Manipulation",
    "T1600":     "Weaken Encryption", "T1565":     "Data Manipulation",
    "T1053.007": "Scheduled Task/Job: Container Orchestration Job", "T1003":     "OS Credential Dumping",
}
