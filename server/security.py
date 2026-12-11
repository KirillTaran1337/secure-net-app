"""Криптографічні примітиви: bcrypt, JWT, TOTP, коди відновлення."""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import time
import uuid

import bcrypt
import jwt
import pyotp

from server.config import Settings

USERNAME_RE = re.compile(r"^[a-z][a-z0-9_.-]{2,31}$")
COMMON_PASSWORDS = {
    "password", "password1", "12345678", "123456789", "qwerty123", "11111111",
    "iloveyou", "admin123", "secret123", "letmein1", "qwertyuiop", "1q2w3e4r",
}
# Фіктивний хеш: перевіряється для неіснуючих користувачів, щоб час відповіді
# не видавав, чи існує обліковий запис (захист від user enumeration).
_DUMMY_HASH = bcrypt.hashpw(b"dummy-password-for-timing", bcrypt.gensalt(12))


class TokenError(Exception):
    def __init__(self, code: str, suspicious: bool = False):
        super().__init__(code)
        self.code = code
        self.suspicious = suspicious


# ---------------- паролі ----------------
def validate_username(username: str) -> str | None:
    if not USERNAME_RE.fullmatch(username or ""):
        return "Логін: 3-32 символи, латиниця в нижньому регістрі, цифри, . _ -; починається з літери"
    return None


def validate_password(password: str, username: str = "") -> str | None:
    if len(password) < 10:
        return "Пароль має містити щонайменше 10 символів"
    if len(password.encode("utf-8")) > 72:
        return "Пароль задовгий (bcrypt обробляє не більше 72 байт)"
    classes = sum(bool(re.search(p, password)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    if classes < 3:
        return "Пароль має містити щонайменше 3 з 4 груп: малі, великі літери, цифри, спецсимволи"
    if password.lower() in COMMON_PASSWORDS or (username and username.lower() in password.lower()):
        return "Пароль занадто простий або містить логін"
    return None


def hash_password(password: str, rounds: int = 12) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds)).decode()


def verify_password(password: str, pwd_hash: str | None) -> bool:
    pw = password.encode("utf-8")
    if len(pw) > 72:
        pw = pw[:72]
    if not pwd_hash:
        bcrypt.checkpw(pw, _DUMMY_HASH)
        return False
    try:
        return bcrypt.checkpw(pw, pwd_hash.encode())
    except ValueError:
        return False


# ---------------- JWT ----------------
def _now() -> int:
    return int(time.time())


def create_access_token(s: Settings, sub: str, role: str, amr: list[str]) -> tuple[str, dict]:
    now = _now()
    payload = {
        "iss": s.issuer, "aud": s.audience, "sub": sub, "role": role, "type": "access",
        "amr": amr, "jti": uuid.uuid4().hex, "iat": now, "nbf": now, "exp": now + s.access_ttl,
    }
    return jwt.encode(payload, s.jwt_secret, algorithm=s.jwt_alg), payload


def create_refresh_token(s: Settings, sub: str, family: str | None = None) -> tuple[str, dict]:
    now = _now()
    payload = {
        "iss": s.issuer, "aud": s.audience, "sub": sub, "type": "refresh",
        "fam": family or uuid.uuid4().hex, "jti": uuid.uuid4().hex, "iat": now, "exp": now + s.refresh_ttl,
    }
    return jwt.encode(payload, s.jwt_secret, algorithm=s.jwt_alg), payload


def decode_token(s: Settings, token: str, expected_type: str) -> dict:
    """Перевіряє підпис, алгоритм (лише HS256), iss/aud, строк дії та тип токена."""
    try:
        header = jwt.get_unverified_header(token)
    except jwt.InvalidTokenError:
        raise TokenError("malformed_token", suspicious=True)
    if header.get("alg") != s.jwt_alg:
        # спроба alg=none або підміни алгоритму — ознака атаки
        raise TokenError(f"bad_alg:{header.get('alg')}", suspicious=True)
    try:
        payload = jwt.decode(
            token, s.jwt_secret, algorithms=[s.jwt_alg], audience=s.audience, issuer=s.issuer,
            options={"require": ["exp", "iat", "sub", "jti", "type", "iss", "aud"]},
        )
    except jwt.ExpiredSignatureError:
        raise TokenError("token_expired")
    except jwt.InvalidSignatureError:
        raise TokenError("bad_signature", suspicious=True)
    except jwt.InvalidTokenError as e:
        raise TokenError(f"invalid_token:{type(e).__name__}", suspicious=True)
    if payload.get("type") != expected_type:
        raise TokenError("wrong_token_type", suspicious=True)
    return payload


# ---------------- TOTP / MFA ----------------
def new_totp_secret() -> str:
    return pyotp.random_base32()


def totp_uri(secret: str, username: str, issuer: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=issuer)


def match_totp_step(secret: str, otp: str, window: int = 1) -> int | None:
    """Повертає номер 30-секундного кроку, якому відповідає код (±window), або None."""
    if not otp or not otp.isdigit() or len(otp) != 6:
        return None
    totp = pyotp.TOTP(secret)
    now_step = int(time.time()) // totp.interval
    for step in range(now_step - window, now_step + window + 1):
        if hmac.compare_digest(totp.generate_otp(step), otp):
            return step
    return None


def new_recovery_codes(n: int = 8) -> list[str]:
    return [f"{secrets.token_hex(3)}-{secrets.token_hex(3)}" for _ in range(n)]


def hash_recovery_code(code: str) -> str:
    return hashlib.sha256(code.strip().lower().encode()).hexdigest()
