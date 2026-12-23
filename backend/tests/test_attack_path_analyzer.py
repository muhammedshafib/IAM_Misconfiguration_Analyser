"""
Unit test for the attack-path analyzer.

Builds a small synthetic account with a known 3-step privilege
escalation chain:

    user/bob --[sts:AssumeRole]--> role/deployer
    role/deployer --[iam:PassRole + launch Lambda]--> role/lambda-exec-admin
    role/lambda-exec-admin --[already Allow:*/Resource:*]--> ADMIN

and asserts the analyzer finds that exact chain. No AWS account or
network access is used — this is pure data-structure analysis, which
is the point: it can run in CI with no credentials at all.
"""

from app.analyzer.attack_path_analyzer import find_attack_paths

SYNTHETIC_SCAN_DATA = {
    "data": {
        "users": [
            {
                "user_name": "bob",
                "arn": "arn:aws:iam::111122223333:user/bob",
                "attached_policies": [
                    {"PolicyArn": "arn:aws:iam::111122223333:policy/AssumeDeployer"}
                ],
                "inline_policies": [],
            }
        ],
        "roles": [
            {
                "role_name": "deployer",
                "arn": "arn:aws:iam::111122223333:role/deployer",
                "attached_policies": [
                    {"PolicyArn": "arn:aws:iam::111122223333:policy/DeployerPerms"}
                ],
                "inline_policies": [],
                "trust_policy": {
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": "arn:aws:iam::111122223333:user/bob"},
                            "Action": "sts:AssumeRole",
                        }
                    ]
                },
            },
            {
                "role_name": "lambda-exec-admin",
                "arn": "arn:aws:iam::111122223333:role/lambda-exec-admin",
                "attached_policies": [
                    {"PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}
                ],
                "inline_policies": [],
                "trust_policy": {
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"Service": "lambda.amazonaws.com"},
                            "Action": "sts:AssumeRole",
                        }
                    ]
                },
            },
        ],
        "policies": [
            {
                "PolicyArn": "arn:aws:iam::111122223333:policy/AssumeDeployer",
                "PolicyDocument": {
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": "sts:AssumeRole",
                            "Resource": "arn:aws:iam::111122223333:role/deployer",
                        }
                    ]
                },
            },
            {
                "PolicyArn": "arn:aws:iam::111122223333:policy/DeployerPerms",
                "PolicyDocument": {
                    "Statement": [
                        {"Effect": "Allow", "Action": ["iam:PassRole"], "Resource": "*"},
                        {
                            "Effect": "Allow",
                            "Action": ["lambda:CreateFunction", "lambda:InvokeFunction"],
                            "Resource": "*",
                        },
                    ]
                },
            },
            {
                "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess",
                "PolicyDocument": {
                    "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
                },
            },
        ],
    }
}


def test_finds_passrole_escalation_chain_to_admin():
    paths = find_attack_paths(SYNTHETIC_SCAN_DATA)

    assert len(paths) >= 1

    bob_path = next(
        p for p in paths if p["start"].endswith("user/bob")
    )

    assert bob_path["steps"][-1]["to"] == "ADMIN"
    assert bob_path["length"] == 3

    techniques = [step["mitre_id"] for step in bob_path["steps"]]
    assert "T1199" in techniques       # sts:AssumeRole
    assert "T1548.005" in techniques   # PassRole / self-escalation


def test_no_paths_when_no_escalation_exists():
    clean_scan_data = {
        "data": {
            "users": [
                {
                    "user_name": "readonly-alice",
                    "arn": "arn:aws:iam::111122223333:user/readonly-alice",
                    "attached_policies": [],
                    "inline_policies": [],
                }
            ],
            "roles": [],
            "policies": [],
        }
    }

    paths = find_attack_paths(clean_scan_data)
    assert paths == []
