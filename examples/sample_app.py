"""Example application demonstrating environment variable usages."""

from __future__ import annotations

import os


def load_config() -> dict[str, object]:
    return {
        "app_env": os.environ["APP_ENV"],
        "port": int(os.getenv("PORT", "8000")),
        "debug": os.getenv("DEBUG", "false").lower() == "true",
        "database_url": os.environ["DATABASE_URL"],
        "jwt_secret": os.environ["JWT_SECRET"],
        "admin_email": os.getenv("ADMIN_EMAIL", "ops@example.com"),
    }
