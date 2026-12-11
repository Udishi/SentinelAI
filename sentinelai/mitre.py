"""Map detection rules to MITRE ATT&CK techniques."""

# A single failed login (R-AUTH-001) is left unmapped: it is not evidence of an attack.
TECHNIQUES = {
    "R-AUTH-002": ("T1110", "Brute Force"),
    "R-PROC-001": ("T1003", "OS Credential Dumping"),
    "R-PROC-002": ("T1059.001", "PowerShell"),
    "R-FILE-001": ("T1003.008", "/etc/passwd and /etc/shadow"),
    "R-PRIV-001": ("T1098", "Account Manipulation"),
}


def technique_for(rule_id):
    hit = TECHNIQUES.get(rule_id)
    return {"id": hit[0], "name": hit[1]} if hit else None
