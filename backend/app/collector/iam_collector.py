
from datetime import datetime, timezone

from app.collector.aws_connection import AWSConnection

from app.collector.iam_users import collect_iam_users
from app.collector.iam_roles import collect_iam_roles
from app.collector.iam_groups import collect_iam_groups
from app.collector.iam_policies import collect_iam_policies
from app.collector.iam_access_keys import collect_iam_access_keys


class IAMCollector:

    def __init__(self, aws_connection: AWSConnection):
        self.aws_connection = aws_connection

    def collect_all(self):

        # Verify the AWS credentials first.
        identity = self.aws_connection.verify_connection()

        # Reuse the same authenticated Boto3 session.
        session = self.aws_connection.session

        # Create IAM client.
        iam_client = session.client(
            "iam",
            region_name=self.aws_connection.region,
        )

        # Collect IAM resources.
        users = collect_iam_users(iam_client)
        roles = collect_iam_roles(iam_client)
        groups = collect_iam_groups(iam_client)
        access_keys = collect_iam_access_keys(iam_client, users)

        policies = collect_iam_policies(
            iam_client,
            users,
            roles,
            groups,
        )

        return {
            "scan_metadata": {
                "account_id": identity["account_id"],
                "identity_arn": identity["arn"],
                "region": identity["region"],
                "collection_time": datetime.now(
                    timezone.utc
                ).isoformat(),
                "collection_status": "completed",
            },
            "summary": {
                "total_users": len(users),
                "total_roles": len(roles),
                "total_groups": len(groups),
                "total_access_keys": len(access_keys),
                "total_policies": len(policies),
            },
            "data": {
                "users": users,
                "roles": roles,
                "groups": groups,
                "access_keys": access_keys,
                "policies": policies,
            },
        }
