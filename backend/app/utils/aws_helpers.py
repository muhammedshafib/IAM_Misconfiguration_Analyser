from typing import Any


def paginate(iam_client, operation: str, **kwargs) -> list[dict]:

    """
    Collect all pages returned by an AWS IAM paginator.

    Args:
        iam_client: Authenticated Boto3 IAM client.
        operation: AWS paginator operation name.
        kwargs: Parameters passed to the paginator.

    Returns:
        Combined list of AWS response items.
    """

    paginator = iam_client.get_paginator(operation)

    results = []

    for page in paginator.paginate(**kwargs):

        # Extract the main result collection.
        for key, value in page.items():

            if key in {
                "ResponseMetadata",
                "IsTruncated",
                "Marker"
            }:
                continue

            if isinstance(value, list):
                results.extend(value)

    return results