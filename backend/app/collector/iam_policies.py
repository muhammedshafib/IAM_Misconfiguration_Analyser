from app.utils.aws_helpers import paginate


def to_iso(value):
    """Convert an AWS datetime to text so it can be saved as JSON."""
    return value.isoformat() if value else None


def collect_iam_policies(iam_client, users, roles, groups):
    attached_arns = set()

    for entity in users + roles + groups:
        for policy in entity.get("attached_policies", []):
            arn = policy.get("PolicyArn") or policy.get("policy_arn")
            if arn:
                attached_arns.add(arn)

    local_policies = paginate(
        iam_client,
        "list_policies",
        Scope="Local",
    )

    for policy in local_policies:
        arn = policy.get("Arn")
        if arn:
            attached_arns.add(arn)

    collected = []

    for arn in sorted(attached_arns):
        response = iam_client.get_policy(PolicyArn=arn)
        policy = response["Policy"]

        version_id = policy.get("DefaultVersionId")

        document = {}

        if version_id:
            version_response = iam_client.get_policy_version(
                PolicyArn=arn,
                VersionId=version_id,
            )
            document = version_response.get(
                "PolicyVersion", {}
            ).get("Document", {})

        collected.append({
            "policy_name": policy.get("PolicyName"),
            "PolicyName": policy.get("PolicyName"),

            "policy_id": policy.get("PolicyId"),
            "policy_arn": arn,
            "PolicyArn": arn,

            "path": policy.get("Path"),
            "description": policy.get("Description"),
            "create_date": to_iso(policy.get("CreateDate")),
            "update_date": to_iso(policy.get("UpdateDate")),

            "default_version_id": version_id,
            "attachment_count": policy.get("AttachmentCount"),
            "is_attachable": policy.get("IsAttachable"),

            "policy_document": document,
            "PolicyDocument": document,
        })

    return collected