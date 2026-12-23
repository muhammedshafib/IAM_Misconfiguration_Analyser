
from pydantic import BaseModel, Field, SecretStr, field_validator
import re


class AWSConnectionRequest(BaseModel):
    access_key_id: str = Field(min_length=16, max_length=128)
    secret_access_key: SecretStr
    region: str = Field(min_length=5, max_length=32)
    session_token: SecretStr | None = None

    @field_validator("access_key_id")
    @classmethod
    def validate_access_key_id(cls, value: str) -> str:
        value = value.strip()

        if not re.fullmatch(r"[A-Z0-9]{16,128}", value):
            raise ValueError("Enter a valid AWS Access Key ID.")

        return value

    @field_validator("region")
    @classmethod
    def validate_region(cls, value: str) -> str:
        value = value.strip().lower()

        if not re.fullmatch(r"[a-z]{2}(-gov)?-[a-z]+-\d", value):
            raise ValueError("Enter a valid AWS region, for example ap-south-1.")

        return value

    def get_secret(self) -> str:
        return self.secret_access_key.get_secret_value()

    def get_session_token(self) -> str | None:
        if self.session_token is None:
            return None
        return self.session_token.get_secret_value()
