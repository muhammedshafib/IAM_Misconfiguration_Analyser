from fnmatch import fnmatchcase


PRIVILEGE_ESCALATION_ACTIONS = {
    "iam:createpolicyversion",
    "iam:setdefaultpolicyversion",
    "iam:attachuserpolicy",
    "iam:attachrolepolicy",
    "iam:attachgrouppolicy",
    "iam:putuserpolicy",
    "iam:putrolepolicy",
    "iam:putgrouppolicy",
    "iam:updaterole",
    "iam:updateassumerolepolicy",
    "iam:createaccesskey",
    "iam:createloginprofile",
    "iam:updateloginprofile",
    "iam:addusertogroup",
    "iam:passrole",
}


def as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def matches_action(pattern, action):
    """True if a policy action such as iam:Put* covers the given action.

    A bare "*" is skipped because the administrator check reports it.
    """
    return pattern != "*" and fnmatchcase(action, pattern)


def make_finding(check_id, title, severity, entity_type,
                 entity, policy_name, description, evidence,
                 recommendation):
    return {
        "check_id": check_id,
        "title": title,
        "severity": severity,
        "resource_type": entity_type,
        "resource_name": (
            entity.get("user_name")
            or entity.get("role_name")
            or entity.get("group_name")
            or "Unknown"
        ),
        "resource_arn": entity.get("arn"),
        "description": description,
        "evidence": {
            "policy_name": policy_name,
            **evidence,
        },
        "recommendation": recommendation,
        "status": "open",
    }


def analyze_policy_document(
    policy_document,
    entity_type,
    entity,
    policy_name,
):
    findings = []

    if not isinstance(policy_document, dict):
        return findings

    statements = as_list(policy_document.get("Statement"))

    for statement in statements:
        if not isinstance(statement, dict):
            continue

        if str(statement.get("Effect", "")).lower() != "allow":
            continue

        actions = [
            str(item).lower()
            for item in as_list(statement.get("Action"))
        ]

        resources = [
            str(item)
            for item in as_list(statement.get("Resource"))
        ]

        conditions = statement.get("Condition") or {}

        # Detect NotAction / NotResource separately.
        if "NotAction" in statement or "NotResource" in statement:
            findings.append(make_finding(
                "not_action_not_resource",
                "IAM policy uses NotAction or NotResource",
                "high",
                entity_type,
                entity,
                policy_name,
                "This Allow statement uses a negated action or resource "
                "scope. Its effective permissions require careful review.",
                {
                    "not_action": statement.get("NotAction"),
                    "not_resource": statement.get("NotResource"),
                    "resource": resources,
                    "condition": conditions,
                },
                "Review the effective permission set and replace broad "
                "negated statements with explicit least-privilege grants.",
            ))

        # Wildcard actions.
        wildcard_actions = [
            action for action in actions
            if action == "*" or action.endswith(":*")
        ]

        if wildcard_actions:
            full_admin = (
                "*" in wildcard_actions
                and "*" in resources
                and not conditions
            )

            findings.append(make_finding(
                "wildcard_permissions",
                "Wildcard IAM permissions detected",
                "critical" if full_admin else "high",
                entity_type,
                entity,
                policy_name,
                "An Allow statement grants wildcard actions. Review "
                "resource scope and conditions to determine the impact.",
                {
                    "actions": wildcard_actions,
                    "resources": resources,
                    "condition": conditions,
                },
                "Replace wildcard permissions with specific required "
                "actions and resource ARNs.",
            ))

        # Administrator-level access.
        if "*" in actions and "*" in resources and not conditions:
            findings.append(make_finding(
                "administrator_access",
                "Unrestricted administrator-level access",
                "critical",
                entity_type,
                entity,
                policy_name,
                "The statement allows all actions on all resources "
                "without a condition.",
                {
                    "actions": actions,
                    "resources": resources,
                },
                "Remove unrestricted access where it is not required. "
                "Use a controlled administrative role.",
            ))

        # Privilege escalation.
        risky = [
            pattern for pattern in actions
            if any(
                matches_action(pattern, action)
                for action in PRIVILEGE_ESCALATION_ACTIONS
            )
        ]

        if risky:
            findings.append(make_finding(
                "privilege_escalation",
                "Potential IAM privilege-escalation permissions",
                "high",
                entity_type,
                entity,
                policy_name,
                "The policy allows IAM actions that may enable a principal "
                "to modify permissions, credentials, group membership, "
                "or role trust relationships.",
                {
                    "risky_actions": risky,
                    "resources": resources,
                    "condition": conditions,
                },
                "Restrict these actions to approved resources. Review "
                "whether the principal can use them to obtain additional "
                "permissions.",
            ))

        # PassRole.
        if any(
            matches_action(pattern, "iam:passrole")
            for pattern in actions
        ):
            broad = not resources or any(
                resource == "*" or resource.endswith(":role/*")
                for resource in resources
            )

            findings.append(make_finding(
                "passrole_permissions",
                "iam:PassRole permission requires review",
                "high" if broad else "medium",
                entity_type,
                entity,
                policy_name,
                "The principal can pass an IAM role to an AWS service. "
                "The risk depends on the roles and services it can pass.",
                {
                    "resources": resources,
                    "condition": conditions,
                    "broad_resource_scope": broad,
                },
                "Restrict PassRole to specific role ARNs and use "
                "iam:PassedToService conditions where appropriate.",
            ))

    return findings


def analyze_entity_policies(entity_type, entity, managed_policies):
    findings = []

    for attached in entity.get("attached_policies", []):
        arn = attached.get("PolicyArn") or attached.get("policy_arn")
        policy = managed_policies.get(arn, {})

        document = (
            policy.get("PolicyDocument")
            or policy.get("policy_document")
        )

        if document:
            name = (
                policy.get("PolicyName")
                or policy.get("policy_name")
                or attached.get("PolicyName")
                or attached.get("policy_name")
                or "Managed policy"
            )

            findings.extend(analyze_policy_document(
                document, entity_type, entity, name
            ))

    for inline in entity.get("inline_policies", []):
        document = (
            inline.get("PolicyDocument")
            or inline.get("document")
        )

        if document:
            name = (
                inline.get("PolicyName")
                or inline.get("policy_name")
                or "Inline policy"
            )

            findings.extend(analyze_policy_document(
                document, entity_type, entity, name
            ))

    return findings