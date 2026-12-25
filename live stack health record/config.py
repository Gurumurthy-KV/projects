import os
import secrets
from pathlib import Path


ROOT = Path(__file__).resolve().parent


class Config:
    ADMIN_EMAIL = "livestockadmin@gmail.com"
    SECRET_KEY = os.environ.get(
        "LIVESTOCK_SECRET_KEY"
    ) or secrets.token_hex(32)
    DATABASE = os.environ.get(
        "LIVESTOCK_DATABASE", str(ROOT / "database" / "livestock.db")
    )
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("LIVESTOCK_COOKIE_SECURE") == "1"
    MAX_CONTENT_LENGTH = 2 * 1024 * 1024
