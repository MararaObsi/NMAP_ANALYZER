"""Small stdlib-only password and bearer-token primitives."""
import base64
import hashlib
import hmac
import os
import secrets
import time


def _secret():
    key = os.getenv("JWT_SECRET_KEY")
    if not key or len(key) < 32:
        raise RuntimeError("Set JWT_SECRET_KEY to a random value of at least 32 characters.")
    return key.encode()


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310000)
    return base64.urlsafe_b64encode(salt + digest).decode()


def verify_password(password: str, stored: str) -> bool:
    try:
        raw = base64.urlsafe_b64decode(stored.encode())
        return hmac.compare_digest(raw[16:], hashlib.pbkdf2_hmac("sha256", password.encode(), raw[:16], 310000))
    except Exception:
        return False


def create_token(user_id: str) -> str:
    payload = base64.urlsafe_b64encode(f"{user_id}:{int(time.time()) + 86400}".encode()).decode().rstrip("=")
    signature = base64.urlsafe_b64encode(hmac.new(_secret(), payload.encode(), hashlib.sha256).digest()).decode().rstrip("=")
    return f"{payload}.{signature}"


def validate_token(token: str):
    try:
        payload, signature = token.split(".", 1)
        expected = base64.urlsafe_b64encode(hmac.new(_secret(), payload.encode(), hashlib.sha256).digest()).decode().rstrip("=")
        if not hmac.compare_digest(signature, expected):
            return None
        user_id, expiry = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)).decode().rsplit(":", 1)
        return user_id if int(expiry) > time.time() else None
    except Exception:
        return None
