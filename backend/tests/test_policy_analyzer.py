from app.analyzer.policy_analyzer import analyze_policy_document


def sample_entity():
    return {
        "user_name": "test-user",
        "arn": "arn:aws:iam::123456789012:user/test-user",
    }


def test_detects_wildcard_permissions():
    document = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "*",
            "Resource": "*",
        }],
    }

    findings = analyze_policy_document(
        document, "user", sample_entity(), "TestPolicy"
    )

    check_ids = [item["check_id"] for item in findings]

    assert "wildcard_permissions" in check_ids
    assert "administrator_access" in check_ids


def test_detects_passrole():
    document = {
        "Statement": [{
            "Effect": "Allow",
            "Action": "iam:PassRole",
            "Resource": "*",
        }]
    }

    findings = analyze_policy_document(
        document, "user", sample_entity(), "PassRolePolicy"
    )

    assert any(
        item["check_id"] == "passrole_permissions"
        for item in findings
    )


def test_detects_policy_version_escalation():
    document = {
        "Statement": [{
            "Effect": "Allow",
            "Action": [
                "iam:CreatePolicyVersion",
                "iam:SetDefaultPolicyVersion",
            ],
            "Resource": "*",
        }]
    }

    findings = analyze_policy_document(
        document, "user", sample_entity(), "EscalationPolicy"
    )

    assert any(
        item["check_id"] == "privilege_escalation"
        for item in findings
    )


def test_detects_notaction():
    document = {
        "Statement": [{
            "Effect": "Allow",
            "NotAction": "iam:DeleteUser",
            "Resource": "*",
        }]
    }

    findings = analyze_policy_document(
        document, "user", sample_entity(), "NotActionPolicy"
    )

    assert any(
        item["check_id"] == "not_action_not_resource"
        for item in findings
    )


def test_ignores_deny_statement():
    document = {
        "Statement": [{
            "Effect": "Deny",
            "Action": "*",
            "Resource": "*",
        }]
    }

    findings = analyze_policy_document(
        document, "user", sample_entity(), "DenyPolicy"
    )

    assert findings == []
