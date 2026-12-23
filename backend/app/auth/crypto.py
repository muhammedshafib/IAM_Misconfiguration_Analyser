"""
Password hashing and signed session tokens.

Standard library only (hashlib.scrypt + HMAC-SHA256), so login needs no
extra packages. Tokens are standard HS256 JWTs.
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

# scrypt cost parameters (about 16 MB of memory per hash).
_N, _R, _P = 2**14, 8, 1

TOKEN_TTL_SECONDS = int(os.getenv("IAM_TOKEN_TTL_SECONDS", str(8 * 3600)))

_DATA_DIR = Path(__file__).resolve().parents[2] / "data"


# ---------------------------------------------------------------- passwords

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=_N, r=_R, p=_P, dklen=32
    )
    return "scrypt${}${}".format(
        base64.b64encode(salt).decode(),
        base64.b64encode(digest).decode(),
    )


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, salt_b64, digest_b64 = stored.split("$")
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
        actual = hashlib.scrypt(
            password.encode("utf-8"), salt=salt, n=_N, r=_R, p=_P, dklen=len(expected)
        )
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


# A real hash used to burn the same CPU time when a username does not exist,
# so response time does not reveal which usernames are valid.
DUMMY_HASH = hash_password(secrets.token_urlsafe(16))


# ------------------------------------------------------------------- tokens

def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _load_secret() -> bytes:
    """
    Signing key: IAM_JWT_SECRET from the environment, otherwise a random key
    created once and kept in backend/data/.jwt_secret so sessions survive
    a server restart.
    """
    env_secret = os.getenv("IAM_JWT_SECRET")
    if env_secret:
        return env_secret.encode("utf-8")

    _DATA_DIR.mkdir(parents=True, exist_ok=True)
    path = _DATA_DIR / ".jwt_secret"
    if path.exists():
        return path.read_bytes().strip()

    key = secrets.token_hex(32).encode()
    path.write_bytes(key)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return key


_SECRET = _load_secret()


def create_token(user_id: int, username: str, session_id: str,
                 ttl: int = TOKEN_TTL_SECONDS) -> tuple[str, int]:
    """Returns (token, expires_at_unix)."""
    now = int(time.time())
    exp = now + ttl
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": str(user_id),
        "username": username,
        "jti": session_id,
        "iat": now,
        "exp": exp,
    }
    signing_input = "{}.{}".format(
        _b64url(json.dumps(header, separators=(",", ":")).encode()),
        _b64url(json.dumps(payload, separators=(",", ":")).encode()),
    )
    signature = hmac.new(_SECRET, signing_input.encode(), hashlib.sha256).digest()
    return f"{signing_input}.{_b64url(signature)}", exp


def decode_token(token: str) -> dict | None:
    """Returns the payload if the signature is valid and not expired."""
    try:
        header_b64, payload_b64, sig_b64 = token.split(".")
        signing_input = f"{header_b64}.{payload_b64}"
        expected = hmac.new(_SECRET, signing_input.encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(expected, _b64url_decode(sig_b64)):
            return None
        header = json.loads(_b64url_decode(header_b64))
        if header.get("alg") != "HS256":
            return None
        payload = json.loads(_b64url_decode(payload_b64))
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        return payload
    except Exception:
        return None
