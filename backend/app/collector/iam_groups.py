from app.utils.aws_helpers import paginate


def to_iso(value):
    """Convert an AWS datetime to text so it can be saved as JSON."""
    return value.isoformat() if value else None


def collect_iam_groups(iam_client):
    groups = paginate(iam_client, "list_groups")
    collected_groups = []

    for group in groups:
        group_name = group["GroupName"]

        # get_group returns the members under "Users"
        members = []
        paginator = iam_client.get_paginator("get_group")

        for page in paginator.paginate(GroupName=group_name):
            members.extend(page.get("Users", []))

        attached = paginate(
            iam_client,
            "list_attached_group_policies",
            GroupName=group_name,
        )

        inline_names = paginate(
            iam_client,
            "list_group_policies",
            GroupName=group_name,
        )

        inline_policies = []

        for name in inline_names:
            response = iam_client.get_group_policy(
                GroupName=group_name,
                PolicyName=name,
            )

            document = response.get("PolicyDocument", {})

            inline_policies.append({
                "policy_name": name,
                "PolicyName": name,
                "document": document,
                "PolicyDocument": document,
            })

        collected_groups.append({
            "group_name": group_name,
            "group_id": group.get("GroupId"),
            "arn": group.get("Arn"),
            "path": group.get("Path"),
            "created_date": to_iso(group.get("CreateDate")),

            "users": [
                {
                    "user_name": member.get("UserName"),
                    "user_id": member.get("UserId"),
                }
                for member in members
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
        })

    return collected_groups