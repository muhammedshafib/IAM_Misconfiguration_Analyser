import boto3

from botocore.exceptions import (
    ClientError,
    BotoCoreError,
    NoCredentialsError,
    PartialCredentialsError,
)


class AWSConnectionError(Exception):
    """Raised when AWS authentication or verification fails."""


class AWSConnection:

    def __init__(
        self,
        access_key_id: str,
        secret_access_key: str,
        region: str,
        session_token: str | None = None,
    ):
        # Remove spaces or newlines picked up while copying and pasting
        self.region = (region or "").strip()
        self.session = None
        self.sts_client = None

        self._access_key_id = (access_key_id or "").strip()
        self._secret_access_key = (secret_access_key or "").strip()
        self._session_token = (session_token or "").strip() or None

    def create_session(self):
        # Without this check, empty keys can make boto3 use
        # credentials already configured on this computer
        if not (
            self._access_key_id
            and self._secret_access_key
            and self.region
        ):
            raise AWSConnectionError(
                "AWS credentials are missing or incomplete."
            )

        try:
            session_arguments = {
                "aws_access_key_id": self._access_key_id,
                "aws_secret_access_key": self._secret_access_key,
                "region_name": self.region,
            }

            if self._session_token:
                session_arguments["aws_session_token"] = self._session_token

            self.session = boto3.Session(**session_arguments)
            return self.session

        except (NoCredentialsError, PartialCredentialsError):
            raise AWSConnectionError(
                "AWS credentials are missing or incomplete."
            )

        except BotoCoreError:
            raise AWSConnectionError(
                "Unable to initialize the AWS session."
            )

    def verify_connection(self):
        if self.session is None:
            self.create_session()

        try:
            self.sts_client = self.session.client(
                "sts",
                region_name=self.region,
            )

            identity = self.sts_client.get_caller_identity()
            arn = identity.get("Arn", "")

            if ":user/" in arn:
                identity_type = "IAM User"
            elif ":assumed-role/" in arn:
                identity_type = "Assumed IAM Role"
            elif ":role/" in arn:
                identity_type = "IAM Role"
            elif arn.endswith(":root"):
                identity_type = "Root User"
            else:
                identity_type = "AWS Identity"

            return {
                "connected": True,
                "account_id": identity.get("Account"),
                "user_id": identity.get("UserId"),
                "arn": arn,
                "identity_type": identity_type,
                "region": self.region,
            }

        except ClientError as error:
            error_code = error.response.get(
                "Error", {}
            ).get("Code", "")

            if error_code in (
                "InvalidClientTokenId",
                "SignatureDoesNotMatch",
                "UnrecognizedClientException",
                "ExpiredToken",
            ):
                raise AWSConnectionError(
                    "AWS rejected the credentials. Check your keys and session token."
                )

            raise AWSConnectionError(
                "AWS could not verify the supplied credentials or permissions."
            )

        except BotoCoreError:
            raise AWSConnectionError(
                "AWS communication failed. Check your network and region."
            )

        except Exception:
            raise AWSConnectionError(
                "An unexpected error occurred during AWS verification."
            )
