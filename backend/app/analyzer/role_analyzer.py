def as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def get_account_id(value):
    """Return the account ID from an ARN or a 12-digit principal."""
    if not isinstance(value, str):
        return None

    if len(value) == 12 and value.isdigit():
        return value

    parts = value.split(":")

    if len(parts) >= 6 and parts[0] == "arn" and parts[4].isdigit():
        return parts[4]

    return None


def analyze_roles(roles):
    findings = []

    for role in roles:
        name = role.get("role_name", "Unknown")
        arn = role.get("arn")

        trust = (
            role.get("assume_role_policy_document")
            or role.get("trust_policy")
            or {}
        )

        statements = as_list(
            trust.get("Statement", [])
            if isinstance(trust, dict) else []
        )

        for statement in statements:
            if not isinstance(statement, dict):
                continue

            if str(statement.get("Effect", "")).lower() != "allow":
                continue

            principal = statement.get("Principal", {})
            conditions = statement.get("Condition") or {}

            broad = (
                principal == "*"
                or (
                    isinstance(principal, dict)
                    and (
                        "*" in as_list(principal.get("AWS"))
                        or "*" in as_list(principal.get("Federated"))
                    )
                )
            )

            if broad:
                findings.append({
                    "check_id": "broad_role_trust",
                    "title": "Role trust policy has wildcard principal",
                    "severity": "critical" if not conditions else "high",
                    "resource_type": "role",
                    "resource_name": name,
                    "resource_arn": arn,
                    "description": (
                        "The trust policy allows a wildcard principal. "
                        "Review whether unintended principals can assume "
                        "this role."
                    ),
                    "evidence": {
                        "principal": principal,
                        "conditions": conditions,
                    },
                    "recommendation": (
                        "Replace wildcard principals with explicitly "
                        "approved accounts, roles or identity providers."
                    ),
                    "status": "open",
                })

            aws_principals = []

            if isinstance(principal, dict):
                aws_principals = as_list(principal.get("AWS"))

            # Only principals from a different account are external.
            own_account = get_account_id(arn)

            external_accounts = [
                value for value in aws_principals
                if get_account_id(value) not in (None, own_account)
            ]

            if external_accounts:
                findings.append({
                    "check_id": "cross_account_role_trust_review",
                    "title": "Cross-account role trust requires review",
                    "severity": "medium",
                    "resource_type": "role",
                    "resource_name": name,
                    "resource_arn": arn,
                    "description": (
                        "The role trusts another AWS account. Confirm "
                        "that this cross-account relationship is intended."
                    ),
                    "evidence": {
                        "trusted_accounts": external_accounts,
                        "conditions": conditions,
                    },
                    "recommendation": (
                        "Prefer specific trusted roles. Require sts:ExternalId "
                        "for applicable third-party access patterns."
                    ),
                    "status": "open",
                })

            # Confused deputy check: service principals.
            service_principals = []

            if isinstance(principal, dict):
                service_principals = as_list(
                    principal.get("Service")
                )

            for service in service_principals:
                if not isinstance(service, str):
                    continue

                # These conditions are relevant to many AWS service
                # integrations, but not universally required.
                condition_text = str(conditions).lower()

                has_source_arn = "aws:sourcearn" in condition_text
                has_source_account = "aws:sourceaccount" in condition_text

                if not has_source_arn and not has_source_account:
                    findings.append({
                        "check_id": "possible_confused_deputy",
                        "title": "Service trust may lack confused-deputy protection",
                        "severity": "medium",
                        "resource_type": "role",
                        "resource_name": name,
                        "resource_arn": arn,
                        "description": (
                            f"The role trusts service {service}, but no "
                            "aws:SourceArn or aws:SourceAccount condition "
                            "was found. Applicability depends on the service."
                        ),
                        "evidence": {
                            "service_principal": service,
                            "conditions": conditions,
                        },
                        "recommendation": (
                            "Check the AWS service's confused-deputy "
                            "guidance and add the appropriate source "
                            "conditions where supported."
                        ),
                        "status": "open",
                    })

        # Role maximum session duration.
        duration = role.get("max_session_duration")

        if isinstance(duration, int) and duration > 3600:
            findings.append({
                "check_id": "long_role_session_duration",
                "title": "Role allows sessions longer than one hour",
                "severity": "low",
                "resource_type": "role",
                "resource_name": name,
                "resource_arn": arn,
                "description": (
                    f"The role maximum session duration is {duration} seconds."
                ),
                "evidence": {
                    "max_session_duration_seconds": duration
                },
                "recommendation": (
                    "Use the shortest session duration that meets the "
                    "workload requirement. Review whether longer sessions "
                    "are justified."
                ),
                "status": "open",
            })

        # Permission boundary review for delegated roles.
        boundary = role.get("permissions_boundary")

        if not boundary:
            findings.append({
                "check_id": "missing_role_permission_boundary",
                "title": "Role has no permissions boundary",
                "severity": "informational",
                "resource_type": "role",
                "resource_name": name,
                "resource_arn": arn,
                "description": (
                    "No permissions boundary is attached. This is a "
                    "review indicator, not automatically a vulnerability."
                ),
                "evidence": {},
                "recommendation": (
                    "Determine whether this role is delegated to "
                    "administrators or workload owners. Apply a boundary "
                    "when required by your governance model."
                ),
                "status": "open",
            })

        # Role inline policy review.
        inline = role.get("inline_policies", [])

        if inline:
            findings.append({
                "check_id": "role_inline_policy_review",
                "title": "Role has inline policies",
                "severity": "informational",
                "resource_type": "role",
                "resource_name": name,
                "resource_arn": arn,
                "description": "One or more inline policies are attached.",
                "evidence": {
                    "inline_policy_names": [
                        item.get("policy_name", "Unknown")
                        for item in inline
                    ]
                },
                "recommendation": (
                    "Review inline permissions and consider reusable "
                    "managed policies where appropriate."
                ),
                "status": "open",
            })

    return findings