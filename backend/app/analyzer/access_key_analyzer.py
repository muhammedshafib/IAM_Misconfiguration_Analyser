from datetime import datetime, timezone, timedelta


OLD_KEY_DAYS = 90
UNUSED_KEY_DAYS = 90


def parse_date(value):
    if not value:
        return None

    if isinstance(value, datetime):
        return value.replace(
            tzinfo=value.tzinfo or timezone.utc
        )

    try:
        parsed = datetime.fromisoformat(
            str(value).replace("Z", "+00:00")
        )

        return parsed.replace(
            tzinfo=parsed.tzinfo or timezone.utc
        )

    except (ValueError, TypeError):
        return None


def analyze_access_keys(access_keys):
    findings = []
    now = datetime.now(timezone.utc)

    for key in access_keys:
        username = key.get("user_name", "Unknown")
        key_id = key.get("access_key_id", "Unknown")

        if str(key.get("status", "")).lower() != "active":
            continue

        created = parse_date(
            key.get("created_date") or key.get("create_date")
        )

        last_used = parse_date(key.get("last_used_date"))

        resource = f"{username} / {key_id}"

        if created and now - created > timedelta(days=OLD_KEY_DAYS):
            findings.append({
                "check_id": "old_access_key",
                "title": "Active access key is older than 90 days",
                "severity": "medium",
                "resource_type": "access_key",
                "resource_name": resource,
                "description": (
                    "The active access key is older than the configured "
                    "90-day rotation threshold."
                ),
                "evidence": {
                    "user_name": username,
                    "access_key_id": key_id,
                    "created_date": created.isoformat(),
                    "age_days": (now - created).days,
                },
                "recommendation": (
                    "Review the key owner and rotate the key using a "
                    "controlled application migration process."
                ),
                "status": "open",
            })

        if last_used is None:
            findings.append({
                "check_id": "unused_access_key",
                "title": "Active access key has no recorded last use",
                "severity": "medium",
                "resource_type": "access_key",
                "resource_name": resource,
                "description": (
                    "AWS returned no last-used timestamp. Verify whether "
                    "the key is genuinely unused."
                ),
                "evidence": {
                    "access_key_id": key_id,
                    "last_used_date": None,
                },
                "recommendation": (
                    "Confirm with the owner before deactivating the key."
                ),
                "status": "open",
            })

        elif now - last_used > timedelta(days=UNUSED_KEY_DAYS):
            findings.append({
                "check_id": "unused_access_key",
                "title": "Active access key has not been used recently",
                "severity": "medium",
                "resource_type": "access_key",
                "resource_name": resource,
                "description": (
                    "The active key has not been used within the "
                    "configured 90-day period."
                ),
                "evidence": {
                    "access_key_id": key_id,
                    "last_used_date": last_used.isoformat(),
                    "days_since_last_use": (now - last_used).days,
                },
                "recommendation": (
                    "Check application dependencies and deactivate "
                    "the key only after confirming it is not required."
                ),
                "status": "open",
            })

    return findings