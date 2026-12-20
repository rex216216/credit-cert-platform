"""Load project-root .env into os.environ for Python scripts."""

from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent
_ENV_LOADED = False


def load_project_env() -> Path | None:
    """Load .env from project root. Returns path if loaded, else None."""
    global _ENV_LOADED
    env_path = ROOT / ".env"
    if not env_path.exists():
        return None
    try:
        from dotenv import load_dotenv
    except ImportError:
        _load_env_manual(env_path)
    else:
        load_dotenv(env_path, override=False)
    _ENV_LOADED = True
    return env_path


def _load_env_manual(env_path: Path) -> None:
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def get_api_key() -> str | None:
    """Bank API key from .env (API_GATEWAY_API_KEY or legacy API_KEY)."""
    load_project_env()
    return os.environ.get("API_GATEWAY_API_KEY") or os.environ.get("API_KEY") or os.environ.get("VITE_API_KEY")
