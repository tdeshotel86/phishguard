"""Command line entry point.

    python -m phishguard inbox            # scan your newest 20 emails
    python -m phishguard inbox --limit 50 --unread
    python -m phishguard file some.eml    # check a saved email file
    python -m phishguard paste            # paste an email's source, then Ctrl+D (Ctrl+Z Enter on Windows)
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from pathlib import Path

from .detector import Result, analyze
from .inbox import fetch_recent

COLORS = {"LIKELY PHISHING": "\033[91m", "SUSPICIOUS": "\033[93m", "LOOKS SAFE": "\033[92m"}
RESET = "\033[0m"


def _color(verdict: str) -> str:
    if not sys.stdout.isatty() or os.environ.get("NO_COLOR"):
        return verdict
    return f"{COLORS.get(verdict, '')}{verdict}{RESET}"


def print_result(r: Result, details: bool = True) -> None:
    print(f"[{_color(r.verdict)}] score {r.score:>3}/100  |  {r.subject[:70]!s}")
    print(f"    from: {r.sender[:90]}")
    if details:
        for f in r.findings:
            print(f"    - {f.reason}")
    print()


def cmd_inbox(args) -> int:
    address = args.email or os.environ.get("PHISHGUARD_EMAIL") or input("Email address: ").strip()
    password = os.environ.get("PHISHGUARD_APP_PASSWORD") or getpass.getpass(
        "App password (hidden while you type): "
    )
    results = []
    try:
        for raw in fetch_recent(address, password.replace(" ", ""), limit=args.limit,
                                folder=args.folder, server=args.server, unread_only=args.unread):
            results.append(analyze(raw, user_address=address))
    except Exception as exc:  # imaplib errors are not very friendly
        msg = str(exc)
        print(f"Could not read the inbox: {msg}", file=sys.stderr)
        if "AUTHENTICATIONFAILED" in msg or "Invalid credentials" in msg or "Application-specific" in msg:
            print("Check the email address and use an App Password, not your normal password. "
                  "See README.md, step 2.", file=sys.stderr)
        elif "Name or service not known" in msg or "getaddrinfo" in msg or "timed out" in msg:
            print("Could not reach the mail server. Check your internet connection.", file=sys.stderr)
        return 1
    return report(results, args)


def report(results: list[Result], args) -> int:
    if args.json:
        print(json.dumps([r.to_dict() for r in results], indent=2))
        return 0
    flagged = [r for r in results if r.verdict != "LOOKS SAFE"]
    shown = results if args.all else flagged
    for r in shown:
        print_result(r)
    print(f"Scanned {len(results)} email(s): "
          f"{sum(r.verdict == 'LIKELY PHISHING' for r in results)} likely phishing, "
          f"{sum(r.verdict == 'SUSPICIOUS' for r in results)} suspicious, "
          f"{sum(r.verdict == 'LOOKS SAFE' for r in results)} look safe.")
    if not args.all and len(shown) < len(results):
        print("(Add --all to list the safe ones too.)")
    return 0


def cmd_file(args) -> int:
    results = [analyze(Path(p).read_bytes()) for p in args.paths]
    args.all = True
    return report(results, args)


def cmd_paste(args) -> int:
    print("Paste the full email source (in Gmail: ⋮ > Show original > Copy to clipboard),")
    print("then press Ctrl+D (Mac/Linux) or Ctrl+Z then Enter (Windows):")
    raw = sys.stdin.read()
    args.all = True
    return report([analyze(raw)], args)


def cmd_auto(args) -> int:
    from .auto import run_once
    try:
        print(run_once(dry_run=args.dry_run))
        return 0
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


def cmd_window(args) -> int:
    from .gui import main as gui_main
    gui_main()
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="phishguard", description="Spot phishing emails.")
    sub = p.add_subparsers(dest="cmd", required=True)

    pi = sub.add_parser("inbox", help="Scan your inbox (read-only).")
    pi.add_argument("--email", help="Your email address (or set PHISHGUARD_EMAIL).")
    pi.add_argument("--limit", type=int, default=20, help="How many recent emails to check (default 20).")
    pi.add_argument("--unread", action="store_true", help="Only check unread emails.")
    pi.add_argument("--folder", default="INBOX", help='Folder to scan, e.g. "[Gmail]/Spam".')
    pi.add_argument("--server", help="IMAP server, if not Gmail/Outlook/Yahoo/iCloud.")
    pi.set_defaults(func=cmd_inbox)

    pf = sub.add_parser("file", help="Check saved .eml files.")
    pf.add_argument("paths", nargs="+")
    pf.set_defaults(func=cmd_file)

    pp = sub.add_parser("paste", help="Paste an email's source to check it.")
    pp.set_defaults(func=cmd_paste)

    pa = sub.add_parser("auto", help="Run one automatic scan with the saved settings.")
    pa.add_argument("--dry-run", action="store_true", help="Show what would be moved without moving it.")
    pa.set_defaults(func=cmd_auto)

    pw = sub.add_parser("window", help="Open the PhishGuard window.")
    pw.set_defaults(func=cmd_window)

    for sp in (pi, pf, pp):
        sp.add_argument("--json", action="store_true", help="Output JSON.")
        sp.add_argument("--all", action="store_true", help="Show safe emails too.")

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
