"""Settings, saved state and password storage for automatic mode.

- Settings and state live in a small JSON file in your user folder
  (Windows: %APPDATA%\\PhishGuard, Mac/Linux: ~/.phishguard).
- The App Password is NOT stored in that file. It goes into the system's
  password vault (Windows Credential Manager, macOS Keychain) via `keyring`.
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

SERVICE = "PhishGuard"


def app_dir() -> Path:
    base = os.environ.get("APPDATA")
    path = Path(base) / "PhishGuard" if base else Path.home() / ".phishguard"
    path.mkdir(parents=True, exist_ok=True)
    return path


def log_path() -> Path:
    return app_dir() / "log.txt"


@dataclass
class Settings:
    email: str = ""
    folder: str = "PhishGuard"       # Gmail label that phishing is moved into
    move_suspicious: bool = False    # also move "suspicious" (25-49), not just "likely phishing"
    interval_minutes: int = 5
    first_run_count: int = 50        # how many existing emails to check the first time


@dataclass
class State:
    uidvalidity: str = ""
    last_uid: int = 0
    last_run: str = ""
    last_result: str = ""
    total_moved: int = 0
    # Message-IDs we've moved. If you move one back to your inbox,
    # PhishGuard sees it here and leaves it alone.
    moved_ids: list[str] = field(default_factory=list)


def _load(path: Path, cls):
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
        return cls(**known)
    except (OSError, ValueError, TypeError):
        return cls()


def _save(path: Path, obj) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(asdict(obj), indent=2), encoding="utf-8")
    tmp.replace(path)


def load_settings() -> Settings:
    return _load(app_dir() / "settings.json", Settings)


def save_settings(s: Settings) -> None:
    _save(app_dir() / "settings.json", s)


def load_state() -> State:
    return _load(app_dir() / "state.json", State)


def save_state(s: State) -> None:
    s.moved_ids = s.moved_ids[-2000:]
    _save(app_dir() / "state.json", s)


def reset_state() -> None:
    (app_dir() / "state.json").unlink(missing_ok=True)


# ---------------------------------------------------------------- passwords

def _keyring():
    try:
        import keyring  # installed by install.bat
        return keyring
    except ImportError:
        raise RuntimeError(
            "The 'keyring' package is missing. Download PhishGuard again or run install.bat "
            f"(or: {Path(sys.executable).name} -m pip install keyring)."
        ) from None


def save_password(email: str, password: str) -> None:
    _keyring().set_password(SERVICE, email, password)


def get_password(email: str) -> str | None:
    return _keyring().get_password(SERVICE, email)


def delete_password(email: str) -> None:
    try:
        _keyring().delete_password(SERVICE, email)
    except Exception:
        pass
