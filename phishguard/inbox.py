"""Read-only inbox access over IMAP (works with Gmail, Outlook, Yahoo, iCloud).

The mailbox is opened read-only and messages are fetched with BODY.PEEK,
so scanning never marks anything as read, moves or deletes mail.
"""

from __future__ import annotations

import imaplib
from typing import Iterator

IMAP_SERVERS = {
    "gmail.com": "imap.gmail.com",
    "googlemail.com": "imap.gmail.com",
    "outlook.com": "outlook.office365.com",
    "hotmail.com": "outlook.office365.com",
    "live.com": "outlook.office365.com",
    "yahoo.com": "imap.mail.yahoo.com",
    "icloud.com": "imap.mail.me.com",
    "me.com": "imap.mail.me.com",
    "aol.com": "imap.aol.com",
}


def guess_server(email_address: str) -> str:
    domain = email_address.rsplit("@", 1)[-1].lower()
    return IMAP_SERVERS.get(domain, f"imap.{domain}")


def fetch_recent(
    email_address: str,
    password: str,
    limit: int = 20,
    folder: str = "INBOX",
    server: str | None = None,
    unread_only: bool = False,
) -> Iterator[bytes]:
    """Yield the raw bytes of the newest `limit` messages, newest first."""
    host = server or guess_server(email_address)
    conn = imaplib.IMAP4_SSL(host)
    try:
        conn.login(email_address, password)
        status, _ = conn.select(folder, readonly=True)
        if status != "OK":
            raise RuntimeError(f"Could not open folder {folder!r}.")
        status, data = conn.search(None, "UNSEEN" if unread_only else "ALL")
        if status != "OK":
            raise RuntimeError("Search failed.")
        ids = data[0].split()[-limit:][::-1] if limit else data[0].split()[::-1]
        for msg_id in ids:
            status, parts = conn.fetch(msg_id, "(BODY.PEEK[])")
            if status != "OK":
                continue
            for part in parts:
                if isinstance(part, tuple):
                    yield part[1]
                    break
    finally:
        try:
            conn.logout()
        except Exception:
            pass
