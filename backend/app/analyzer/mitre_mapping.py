"""
Maps each detection check to a MITRE ATT&CK for Cloud technique.

This does not change what is detected. It only labels existing findings
with the attacker technique they correspond to, so the report reads the
way a red-team / threat-informed assessment does.

Reference: https://attack.mitre.org/matrices/enterprise/cloud/
"""

CHECK_ID_TO_MITRE = {
    "administrator_access": {
        "id": "T1098",
        "name": "Account Manipulation",
        "tactic": "Privilege Escalation / Persistence",
    },
    "wildcard_permissions": {
        "id": "T1098.001",
        "name": "Account Manipulation: Additional Cloud Credentials",
        "tactic": "Privilege Escalation / Persistence",
    },
    "privilege_escalation": {
        "id": "T1548.005",
        "name": "Abuse Elevation Control Mechanism: Temporary Elevated Cloud Access",
        "tactic": "Privilege Escalation",
    },
    "passrole_permissions": {
        "id": "T1548.005",
        "name": "Abuse Elevation Control Mechanism: Temporary Elevated Cloud Access",
        "tactic": "Privilege Escalation",
    },
    "not_action_not_resource": {
        "id": "T1098",
        "name": "Account Manipulation",
        "tactic": "Privilege Escalation / Persistence",
    },
    "broad_role_trust": {
        "id": "T1199",
        "name": "Trusted Relationship",
        "tactic": "Initial Access",
    },
    "cross_account_role_trust_review": {
        "id": "T1199",
        "name": "Trusted Relationship",
        "tactic": "Initial Access",
    },
    "possible_confused_deputy": {
        "id": "T1199",
        "name": "Trusted Relationship (Confused Deputy)",
        "tactic": "Initial Access",
    },
    "missing_mfa": {
        "id": "T1556",
        "name": "Modify Authentication Process",
        "tactic": "Credential Access / Defense Evasion",
    },
    "inactive_user": {
        "id": "T1078.004",
        "name": "Valid Accounts: Cloud Accounts",
        "tactic": "Initial Access / Persistence",
    },
    "old_access_key": {
        "id": "T1078.004",
        "name": "Valid Accounts: Cloud Accounts",
        "tactic": "Initial Access / Persistence",
    },
    "unused_access_key": {
        "id": "T1078.004",
        "name": "Valid Accounts: Cloud Accounts",
        "tactic": "Initial Access / Persistence",
    },
    "inline_policy_review": {
        "id": "T1098",
        "name": "Account Manipulation",
        "tactic": "Persistence",
    },
    "role_inline_policy_review": {
        "id": "T1098",
        "name": "Account Manipulation",
        "tactic": "Persistence",
    },
    "long_role_session_duration": {
        "id": "T1098.001",
        "name": "Account Manipulation: Additional Cloud Credentials",
        "tactic": "Persistence",
    },
    "missing_role_permission_boundary": {
        "id": "T1098",
        "name": "Account Manipulation",
        "tactic": "Privilege Escalation",
    },
}


def tag_with_mitre(finding: dict) -> dict:
    """Attach a mitre_attack block to one finding. Does not mutate severity
    or any detection logic — labelling only."""

    technique = CHECK_ID_TO_MITRE.get(finding.get("check_id"))

    if technique:
        finding["mitre_attack"] = technique

    return finding


def tag_findings_with_mitre(findings: list[dict]) -> list[dict]:
    return [tag_with_mitre(finding) for finding in findings]
