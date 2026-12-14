"""Automatic mode: check new inbox mail and move phishing into a folder.

Nothing is ever deleted. Flagged emails are moved to a Gmail label/folder
(default "PhishGuard"). Drag an email back to your Inbox and PhishGuard
remembers it and won't move it again.
"""

from __future__ import annotations

import imaplib
import re
from datetime import datetime
from email.utils import parseaddr

from . import config
from .detector import analyze, parse_email
from .inbox import guess_server

FOLDER_RE = re.compile(r"^[A-Za-z0-9_\-/]{1,60}$")


def valid_folder(name: str) -> bool:
    """Letters, numbers, - _ and / only, so it never needs IMAP quoting."""
    return bool(FOLDER_RE.match(name)) and name.upper() != "INBOX"


def log(line: str) -> None:
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M")
    path = config.log_path()
    try:
        # Keep the log small: trim to the last 500 lines.
        old = path.read_text(encoding="utf-8").splitlines()[-499:] if path.exists() else []
        path.write_text("\n".join(old + [f"{stamp}  {line}"]) + "\n", encoding="utf-8")
    except OSError:
        pass


def _uids(data) -> list[int]:
    return [int(x) for x in (data[0] or b"").split()] if data else []


def _move(conn, uid: int, folder: str) -> bool:
    typ, _ = conn.uid("MOVE", str(uid), folder)
    if typ == "OK":
        return True
    # Fallback for servers without MOVE: copy, then remove from Inbox.
    typ, _ = conn.uid("COPY", str(uid), folder)
    if typ != "OK":
        return False
    conn.uid("STORE", str(uid), "+FLAGS", "(\\Deleted)")
    conn.expunge()
    return True


def run_once(settings: config.Settings | None = None, password: str | None = None,
             connect=None, dry_run: bool = False) -> str:
    """Scan new inbox mail once. Returns a one-line summary."""
    settings = settings or config.load_settings()
    if not settings.email:
        raise RuntimeError("PhishGuard isn't set up yet. Open the PhishGuard window first.")
    if not valid_folder(settings.folder):
        raise RuntimeError(f"Folder name {settings.folder!r} isn't allowed.")
    password = password or config.get_password(settings.email)
    if not password:
        raise RuntimeError("No saved App Password. Open the PhishGuard window and save it again.")

    state = config.load_state()
    conn = (connect or imaplib.IMAP4_SSL)(guess_server(settings.email))
    moved, checked, flagged_kept = [], 0, 0
    try:
        conn.login(settings.email, password.replace(" ", ""))
        if not dry_run:
            conn.create(settings.folder)  # "already exists" errors are fine
        typ, _ = conn.select("INBOX", readonly=dry_run)
        if typ != "OK":
            raise RuntimeError("Could not open the Inbox.")
        validity = (conn.response("UIDVALIDITY")[1] or [b""])[0]
        validity = validity.decode() if isinstance(validity, bytes) else str(validity or "")

        if state.last_uid and state.uidvalidity == validity:
            _, data = conn.uid("SEARCH", None, f"UID {state.last_uid + 1}:*")
            uids = [u for u in _uids(data) if u > state.last_uid]
        else:  # first run: only look at the most recent emails
            _, data = conn.uid("SEARCH", None, "ALL")
            uids = _uids(data)[-settings.first_run_count:]

        for uid in uids:
            typ, parts = conn.uid("FETCH", str(uid), "(BODY.PEEK[])")
            raw = next((p[1] for p in parts or [] if isinstance(p, tuple)), None)
            state.last_uid = max(state.last_uid, uid)
            if typ != "OK" or raw is None:
                continue
            checked += 1
            msg = parse_email(raw)
            msg_id = str(msg.get("Message-ID", "") or "").strip()
            if msg_id and msg_id in state.moved_ids:
                continue  # you moved it back to the Inbox, so leave it there
            result = analyze(msg, user_address=settings.email)
            wanted = result.verdict == "LIKELY PHISHING" or (
                settings.move_suspicious and result.verdict == "SUSPICIOUS")
            if not wanted:
                if result.verdict != "LOOKS SAFE":
                    flagged_kept += 1
                continue
            sender = parseaddr(result.sender)[1] or result.sender
            reasons = "; ".join(f.reason for f in result.findings[:2])
            if dry_run or _move(conn, uid, settings.folder):
                moved.append(result)
                if msg_id:
                    state.moved_ids.append(msg_id)
                log(f"{'WOULD MOVE' if dry_run else 'MOVED'} [{result.score}] "
                    f"{result.subject[:70]!r} from {sender}  ({reasons})")
            else:
                log(f"Could not move {result.subject[:70]!r} from {sender}")
    finally:
        try:
            conn.logout()
        except Exception:
            pass

    state.uidvalidity = validity
    state.last_run = datetime.now().strftime("%Y-%m-%d %H:%M")
    state.total_moved += 0 if dry_run else len(moved)
    summary = f"Checked {checked} new email(s), moved {len(moved)} to {settings.folder}."
    if flagged_kept:
        summary += f" {flagged_kept} suspicious left in Inbox."
    state.last_result = summary
    if not dry_run:
        config.save_state(state)
    log(summary)
    return summary


def run_background() -> int:
    """Entry point for the scheduled task. Never raises; problems go to the log."""
    try:
        run_once()
        return 0
    except Exception as exc:
        msg = str(exc)
        if "AUTHENTICATIONFAILED" in msg or "Invalid credentials" in msg:
            msg = "Gmail rejected the App Password. Open PhishGuard and save a new one."
        log(f"ERROR: {msg}")
        state = config.load_state()
        state.last_result = f"Error: {msg}"
        state.last_run = datetime.now().strftime("%Y-%m-%d %H:%M")
        config.save_state(state)
        return 1
