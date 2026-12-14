"""Helpers used by install.bat and uninstall.bat."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

from . import config, scheduler

ROOT = Path(__file__).resolve().parent.parent
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _desktop_shortcut() -> Path:
    out = subprocess.run(
        ["powershell", "-NoProfile", "-Command", "[Environment]::GetFolderPath('Desktop')"],
        capture_output=True, text=True, creationflags=NO_WINDOW)
    desktop = out.stdout.strip() or str(Path.home() / "Desktop")
    return Path(desktop) / "PhishGuard.lnk"


def _ps_quote(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def install() -> int:
    link = _desktop_shortcut()
    script = (
        "$s=(New-Object -ComObject WScript.Shell).CreateShortcut(" + _ps_quote(str(link)) + ");"
        "$s.TargetPath=" + _ps_quote(scheduler.pythonw()) + ";"
        "$s.Arguments=" + _ps_quote('"' + str(ROOT / "PhishGuard.pyw") + '"') + ";"
        "$s.WorkingDirectory=" + _ps_quote(str(ROOT)) + ";"
        "$s.Description='PhishGuard';$s.Save()"
    )
    r = subprocess.run(["powershell", "-NoProfile", "-Command", script],
                       capture_output=True, text=True, creationflags=NO_WINDOW)
    if r.returncode == 0:
        print(f"Added a PhishGuard shortcut to your Desktop.")
    else:
        print("Couldn't add a Desktop shortcut (you can still double-click PhishGuard.pyw).")
    subprocess.Popen([scheduler.pythonw(), str(ROOT / "PhishGuard.pyw")], cwd=str(ROOT))
    return 0


def uninstall() -> int:
    scheduler.turn_off()
    print("Turned off automatic scanning.")
    settings = config.load_settings()
    if settings.email:
        try:
            config.delete_password(settings.email)
            print("Removed the saved App Password from Windows Credential Manager.")
        except RuntimeError:
            pass
    shutil.rmtree(config.app_dir(), ignore_errors=True)
    print("Removed PhishGuard's settings and log.")
    try:
        _desktop_shortcut().unlink(missing_ok=True)
        print("Removed the Desktop shortcut.")
    except OSError:
        pass
    print(f'\nYour emails were not touched. Anything already in the "{settings.folder}" '
          "folder in Gmail stays there; move it back or delete the label in Gmail if you like.")
    print("You can now delete this PhishGuard folder.")
    return 0


if __name__ == "__main__":
    sys.exit(uninstall() if "uninstall" in sys.argv else install())
