"""Application configuration, persistent secret management, and SRS constants."""

from __future__ import annotations

import os
from pathlib import Path
from cryptography.fernet import Fernet
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

SECRETS_DIR = BASE_DIR / ".secrets"
SECRETS_DIR.mkdir(parents=True, exist_ok=True)
MODELS_DIR = BASE_DIR / "models"
UPLOADS_DIR = BASE_DIR / "uploads"
UPLOADS_DIR.mkdir(parents=True, exist_ok=True)


def _load_or_create_secret(env_key: str, filename: str, generator) -> str:
    env_val = os.getenv(env_key)
    if env_val and env_val.strip():
        return env_val.strip()
    secret_file = SECRETS_DIR / filename
    if secret_file.exists():
        return secret_file.read_text(encoding="utf-8").strip()
    value = generator()
    secret_file.write_text(value, encoding="utf-8")
    return value


FERNET_KEY: str = _load_or_create_secret(
    "CYBERGUARDIAN_FERNET_KEY",
    "fernet.key",
    lambda: Fernet.generate_key().decode("utf-8"),
)
JWT_SECRET: str = _load_or_create_secret(
    "CYBERGUARDIAN_JWT_SECRET",
    "jwt.key",
    lambda: os.urandom(32).hex(),
)
JWT_ALGORITHM = "HS256"
JWT_EXPIRE_HOURS = int(os.getenv("CYBERGUARDIAN_JWT_EXPIRE_HOURS", "24"))

DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite:///{(BASE_DIR / 'cyberguardian.db').as_posix()}")

MAX_IMAGE_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB
MAX_MEDIA_UPLOAD_BYTES = 25 * 1024 * 1024  # 25 MB
MAX_EVIDENCE_UPLOAD_BYTES = 15 * 1024 * 1024

DEFAULT_RETENTION_DAYS = int(os.getenv("CYBERGUARDIAN_RETENTION_DAYS", "90"))
APP_VERSION = "2.1.0"
