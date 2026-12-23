from app.analyzer.analyzer_engine import analyze_scan_data


sample_scan = {
    "scan_metadata": {
        "account_id": "123456789012",
        "region": "global",
    },
    "data": {
        "users": [
            {
                "user_name": "test-admin",
                "arn": "arn:aws:iam::123456789012:user/test-admin",
                "mfa_enabled": False,
                "mfa_devices": [],
                "password_last_used": None,
                "attached_policies": [
                    {
                        "PolicyName": "TestAdminPolicy",
                        "PolicyArn": "arn:aws:iam::123456789012:policy/TestAdminPolicy",
                    }
                ],
                "inline_policies": [],
            }
        ],
        "roles": [
            {
                "role_name": "test-role",
                "arn": "arn:aws:iam::123456789012:role/test-role",
                "assume_role_policy_document": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": "*",
                            "Action": "sts:AssumeRole",
                        }
                    ],
                },
                "attached_policies": [],
                "inline_policies": [],
            }
        ],
        "groups": [],
        "access_keys": [
            {
                "user_name": "test-admin",
                "access_key_id": "AKIAEXAMPLE123456",
                "status": "Active",
                "create_date": "2025-01-01T00:00:00+00:00",
                "last_used_date": None,
            }
        ],
        "policies": [
            {
                "PolicyName": "TestAdminPolicy",
                "PolicyArn": "arn:aws:iam::123456789012:policy/TestAdminPolicy",
                "PolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": "*",
                            "Resource": "*",
                        }
                    ],
                },
            }
        ],
    },
}


if __name__ == "__main__":
    result = analyze_scan_data(sample_scan)

    print("\nIAM ANALYZER TEST")
    print("=================")

    print("\nSummary:")
    print(result["summary"])

    print("\nFindings:")

    for finding in result["findings"]:
        print(
            f"\n[{finding['severity'].upper()}] "
            f"{finding['title']}"
        )
        print(f"Check ID: {finding['check_id']}")
        print(f"Resource: {finding['resource_name']}")
        print(f"Finding ID: {finding['finding_id']}")
        print(f"Recommendation: {finding['recommendation']}")