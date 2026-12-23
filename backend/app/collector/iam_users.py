from app.utils.aws_helpers import paginate


def to_iso(value):
    """Convert an AWS datetime to text so it can be saved as JSON."""
    return value.isoformat() if value else None


def collect_iam_users(iam_client):
    users = paginate(iam_client, "list_users")
    collected_users = []

    for user in users:
        username = user["UserName"]

        mfa_devices = paginate(
            iam_client,
            "list_mfa_devices",
            UserName=username,
        )

        attached = paginate(
            iam_client,
            "list_attached_user_policies",
            UserName=username,
        )

        inline_names = paginate(
            iam_client,
            "list_user_policies",
            UserName=username,
        )

        inline_policies = []

        for name in inline_names:
            response = iam_client.get_user_policy(
                UserName=username,
                PolicyName=name,
            )

            inline_policies.append({
                "policy_name": name,
                "PolicyName": name,
                "document": response.get("PolicyDocument", {}),
                "PolicyDocument": response.get("PolicyDocument", {}),
            })

        groups = paginate(
            iam_client,
            "list_groups_for_user",
            UserName=username,
        )

        collected_users.append({
            "user_name": username,
            "user_id": user.get("UserId"),
            "arn": user.get("Arn"),
            "path": user.get("Path"),
            "created_date": to_iso(user.get("CreateDate")),
            "password_last_used": to_iso(user.get("PasswordLastUsed")),

            "mfa_enabled": bool(mfa_devices),
            "mfa_devices": [
                {
                    **device,
                    "EnableDate": to_iso(device.get("EnableDate")),
                }
                for device in mfa_devices
            ],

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

            "groups": [
                {
                    "group_name": item.get("GroupName"),
                    "group_id": item.get("GroupId"),
                }
                for item in groups
            ],
        })

    return collected_users
