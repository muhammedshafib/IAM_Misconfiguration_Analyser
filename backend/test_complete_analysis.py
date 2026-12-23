from app.analyzer.risk_engine import evaluate_scan


sample_scan = {
    "scan_metadata": {
        "account_id": "123456789012",
        "region": "global",
    },
    "data": {
        "users": [
            {
                "user_name": "test-user",
                "arn": "arn:aws:iam::123456789012:user/test-user",
                "mfa_enabled": False,
                "mfa_devices": [],
                "password_last_used": None,
                "attached_policies": [],
                "inline_policies": [],
            }
        ],
        "roles": [],
        "groups": [],
        "access_keys": [],
        "policies": [],
    },
}


if __name__ == "__main__":
    result = evaluate_scan(sample_scan)

    print("\nCOMPLETE IAM ANALYSIS")
    print("=====================")

    print("\nRisk Summary:")
    print(result["risk_summary"])

    print("\nFinding Status Summary:")
    print(result["finding_status_summary"])

    print("\nFindings:")

    for finding in result["findings"]:
        print(
            finding["severity"].upper(),
            finding["title"],
            "| Risk points:",
            finding["risk_points"],
        )