def to_iso(value):
    """Convert an AWS datetime to text so it can be saved as JSON."""
    return value.isoformat() if value else None


def collect_iam_access_keys(iam_client, users):
    collected = []

    for user in users:
        username = user["user_name"]

        response = iam_client.list_access_keys(
            UserName=username
        )

        for key in response.get("AccessKeyMetadata", []):
            key_id = key.get("AccessKeyId")

            last_response = iam_client.get_access_key_last_used(
                AccessKeyId=key_id
            )

            last_used = last_response.get(
                "AccessKeyLastUsed", {}
            )

            created = to_iso(key.get("CreateDate"))

            collected.append({
                "user_name": username,
                "access_key_id": key_id,
                "status": key.get("Status"),

                "created_date": created,
                "create_date": created,

                "last_used_date": to_iso(
                    last_used.get("LastUsedDate")
                ),
                "last_used_service": last_used.get("ServiceName"),
                "last_used_region": last_used.get("Region"),
            })

    return collected