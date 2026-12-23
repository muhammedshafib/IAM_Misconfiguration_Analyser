from app.utils.aws_helpers import paginate


def to_iso(value):
    """Convert an AWS datetime to text so it can be saved as JSON."""
    return value.isoformat() if value else None


def collect_iam_roles(iam_client):
    roles = paginate(iam_client, "list_roles")
    collected_roles = []

    for role in roles:
        role_name = role["RoleName"]

        # list_roles does not return RoleLastUsed or
        # PermissionsBoundary, so request the full role details.
        role_details = iam_client.get_role(
            RoleName=role_name,
        )["Role"]

        attached = paginate(
            iam_client,
            "list_attached_role_policies",
            RoleName=role_name,
        )

        inline_names = paginate(
            iam_client,
            "list_role_policies",
            RoleName=role_name,
        )

        inline_policies = []

        for name in inline_names:
            response = iam_client.get_role_policy(
                RoleName=role_name,
                PolicyName=name,
            )

            document = response.get("PolicyDocument", {})

            inline_policies.append({
                "policy_name": name,
                "PolicyName": name,
                "document": document,
                "PolicyDocument": document,
            })

        trust_policy = role.get("AssumeRolePolicyDocument", {})
        last_used = role_details.get("RoleLastUsed", {})

        collected_roles.append({
            "role_name": role_name,
            "role_id": role.get("RoleId"),
            "arn": role.get("Arn"),
            "path": role.get("Path"),
            "created_date": to_iso(role.get("CreateDate")),
            "description": role_details.get("Description"),

            "max_session_duration": role.get("MaxSessionDuration"),

            "trust_policy": trust_policy,
            "assume_role_policy_document": trust_policy,

            "last_used_date": to_iso(last_used.get("LastUsedDate")),
            "last_used_region": last_used.get("Region"),

            "permissions_boundary": role_details.get(
                "PermissionsBoundary"
            ),

            "attached_policies": [
                {
                    "policy_name": item.get("PolicyName"),
                    "PolicyName": item.get("PolicyName"),
                    "policy_arn": item.get("PolicyArn"),
                    "PolicyArn": item.get("PolicyArn"),
                }
                for item in attached
            ],

            "inline_policies": inline_policies,
        })

    return collected_roles
