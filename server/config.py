"""Налаштування сервера. Усі параметри безпеки задаються через змінні оточення."""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def _env_bool(name: str, default: bool) -> bool:
    v = os.environ.get(name)
    if v is None:
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


def _env_int(name: str, default: int) -> int:
    return int(os.environ.get(name, default))


def _env_float(name: str, default: float) -> float:
    return float(os.environ.get(name, default))


def _load_or_create_secret(path: Path) -> str:
    """Секрет для підпису JWT: з файлу або генерується один раз (256 біт)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        return path.read_text(encoding="utf-8").strip()
    secret = secrets.token_urlsafe(48)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(secret)
    return secret


@dataclass
class Settings:
    data_dir: Path
    db_path: Path
    log_path: Path
    jwt_secret: str
    jwt_alg: str = "HS256"
    access_ttl: int = 900                 # 15 хв
    refresh_ttl: int = 7 * 24 * 3600      # 7 днів
    issuer: str = "secure-net-app"
    audience: str = "secure-net-client"
    bcrypt_rounds: int = 12
    # захист від перебору
    login_max_attempts: int = 5           # спроб на пару (IP, логін) за вікно
    login_window: int = 60
    ip_login_max: int = 20                # спроб з одного IP (усі логіни) за вікно
    lockout_threshold: int = 10           # невдалих спроб поспіль -> блокування облікового запису
    lockout_seconds: int = 300
    # захист від флуду (token bucket на IP)
    rate_limit_enabled: bool = True
    ip_rps: float = 20.0
    ip_burst: int = 40
    # MFA / доступ
    require_mfa_for_admin: bool = True
    allow_registration: bool = True
    totp_issuer: str = "SecureNetApp"
    cors_origins: list[str] = field(default_factory=list)


def load_settings() -> Settings:
    data_dir = Path(os.environ.get("APP_DATA_DIR", BASE_DIR / "data"))
    data_dir.mkdir(parents=True, exist_ok=True)
    secret = os.environ.get("JWT_SECRET") or _load_or_create_secret(data_dir / "jwt.key")
    if len(secret) < 32:
        raise RuntimeError("JWT_SECRET має містити щонайменше 32 символи")
    origins = [o.strip() for o in os.environ.get("CORS_ORIGINS", "").split(",") if o.strip()]
    return Settings(
        data_dir=data_dir,
        db_path=Path(os.environ.get("APP_DB", data_dir / "app.db")),
        log_path=Path(os.environ.get("APP_LOG", BASE_DIR / "logs" / "app.jsonl")),
        jwt_secret=secret,
        access_ttl=_env_int("JWT_TTL", 900),
        refresh_ttl=_env_int("REFRESH_TTL", 7 * 24 * 3600),
        bcrypt_rounds=_env_int("BCRYPT_ROUNDS", 12),
        login_max_attempts=_env_int("LOGIN_MAX_ATTEMPTS", 5),
        login_window=_env_int("LOGIN_WINDOW", 60),
        ip_login_max=_env_int("IP_LOGIN_MAX", 20),
        lockout_threshold=_env_int("LOCKOUT_THRESHOLD", 10),
        lockout_seconds=_env_int("LOCKOUT_SECONDS", 300),
        rate_limit_enabled=_env_bool("RATE_LIMIT_ENABLED", True),
        ip_rps=_env_float("IP_RPS", 20.0),
        ip_burst=_env_int("IP_BURST", 40),
        require_mfa_for_admin=_env_bool("REQUIRE_MFA_FOR_ADMIN", True),
        allow_registration=_env_bool("ALLOW_REGISTRATION", True),
        cors_origins=origins,
    )
