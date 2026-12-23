import hashlib
import json

from app.analyzer.policy_analyzer import analyze_entity_policies
from app.analyzer.user_analyzer import analyze_users
from app.analyzer.role_analyzer import analyze_roles
from app.analyzer.access_key_analyzer import analyze_access_keys
from app.analyzer.mitre_mapping import tag_findings_with_mitre


# Evidence values that change from day to day
VOLATILE_EVIDENCE_KEYS = {
    "age_days",
    "days_since_last_use",
}


def build_policy_map(policies):
    policy_map = {}

    for policy in policies or []:
        if not isinstance(policy, dict):
            continue

        arn = policy.get("PolicyArn") or policy.get("policy_arn")

        if arn:
            policy_map[arn] = {
                **policy,
                "PolicyName": (
                    policy.get("PolicyName")
                    or policy.get("policy_name")
                ),
                "PolicyDocument": (
                    policy.get("PolicyDocument")
                    or policy.get("policy_document")
                ),
            }

    return policy_map


def assign_finding_ids(findings):
    """Give each finding a stable ID and remove exact duplicates."""
    unique_findings = {}

    for finding in findings:
        evidence = {
            key: value
            for key, value in (finding.get("evidence") or {}).items()
            if key not in VOLATILE_EVIDENCE_KEYS
        }

        identity = "|".join([
            str(finding.get("check_id") or ""),
            str(finding.get("resource_type") or ""),
            str(finding.get("resource_name") or ""),
            json.dumps(evidence, sort_keys=True, default=str),
        ])

        digest = hashlib.sha256(
            identity.encode("utf-8")
        ).hexdigest()[:16]

        finding["finding_id"] = f"F-{digest}"

        unique_findings.setdefault(finding["finding_id"], finding)

    return list(unique_findings.values())


def analyze_scan_data(scan_data):
    data = scan_data.get("data", {})

    users = data.get("users", [])
    roles = data.get("roles", [])
    groups = data.get("groups", [])
    access_keys = data.get("access_keys", [])
    policies = data.get("policies", [])

    policy_map = build_policy_map(policies)

    findings = []

    findings.extend(analyze_users(users))
    findings.extend(analyze_roles(roles))
    findings.extend(analyze_access_keys(access_keys))

    for entity_type, entities in [
        ("user", users),
        ("role", roles),
        ("group", groups),
    ]:
        for entity in entities:
            findings.extend(
                analyze_entity_policies(
                    entity_type,
                    entity,
                    policy_map,
                )
            )

    findings = assign_finding_ids(findings)
    findings = tag_findings_with_mitre(findings)

    severity_counts = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "informational": 0,
    }

    for finding in findings:
        severity = str(
            finding.get("severity") or "informational"
        ).lower()

        if severity in severity_counts:
            severity_counts[severity] += 1

    return {
        "scan_metadata": scan_data.get("scan_metadata", {}),
        "summary": {
            "total_findings": len(findings),
            "severity_counts": severity_counts,
            "resources_analyzed": {
                "users": len(users),
                "roles": len(roles),
                "groups": len(groups),
                "access_keys": len(access_keys),
                "managed_policies": len(policy_map),
            },
        },
        "findings": findings,
    }