from datetime import datetime, timezone, timedelta


INACTIVE_DAYS = 90


def _parse_date(value):
    if not value:
        return None

    if isinstance(value, datetime):
        return value.replace(tzinfo=value.tzinfo or timezone.utc)

    try:
        parsed = datetime.fromisoformat(
            str(value).replace("Z", "+00:00")
        )
        return parsed.replace(
            tzinfo=parsed.tzinfo or timezone.utc
        )
    except (ValueError, TypeError):
        return None


def analyze_users(users: list[dict]) -> list[dict]:
    findings = []
    now = datetime.now(timezone.utc)

    for user in users:
        username = user.get("user_name", "Unknown")
        arn = user.get("arn")

        # 1. Missing MFA
        if not user.get("mfa_enabled", False):
            findings.append({
                "check_id": "missing_mfa",
                "title": "IAM user has no MFA device",
                "severity": "high",
                "resource_type": "user",
                "resource_name": username,
                "resource_arn": arn,
                "description": (
                    "No MFA device was found for this IAM user."
                ),
                "evidence": {
                    "mfa_enabled": False,
                    "mfa_devices": user.get("mfa_devices", []),
                },
                "recommendation": (
                    "Enable MFA for the user. Prefer phishing-resistant "
                    "MFA where supported and appropriate."
                ),
                "status": "open",
            })

        # 2. Inline policy review
        inline_policies = user.get("inline_policies", [])

        if inline_policies:
            findings.append({
                "check_id": "inline_policy_review",
                "title": "User has directly embedded inline policies",
                "severity": "informational",
                "resource_type": "user",
                "resource_name": username,
                "resource_arn": arn,
                "description": (
                    "Inline policies are attached directly to this user. "
                    "Their permissions should be reviewed for least privilege."
                ),
                "evidence": {
                    "inline_policy_names": [
                        policy.get("PolicyName", "Unknown")
                        for policy in inline_policies
                    ]
                },
                "recommendation": (
                    "Review the inline policy documents. Consider using "
                    "reusable managed policies where appropriate."
                ),
                "status": "open",
            })

        # 3. Old console activity
        last_used = _parse_date(user.get("password_last_used"))

        if last_used and now - last_used > timedelta(days=INACTIVE_DAYS):
            days_inactive = (now - last_used).days

            findings.append({
                "check_id": "inactive_user",
                "title": "IAM user has old console activity",
                "severity": "medium",
                "resource_type": "user",
                "resource_name": username,
                "resource_arn": arn,
                "description": (
                    f"The last recorded console password use was "
                    f"{days_inactive} days ago."
                ),
                "evidence": {
                    "password_last_used": last_used.isoformat(),
                    "inactive_days": days_inactive,
                    "threshold_days": INACTIVE_DAYS,
                },
                "recommendation": (
                    "Confirm whether the account is still required. "
                    "Disable or remove unused credentials only after "
                    "approval from the account owner."
                ),
                "status": "open",
            })

    return findings