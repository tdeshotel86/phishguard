"""Standalone Windows app (PhishGuard.exe built with PyInstaller).

The .exe installs itself: the first time someone double-clicks the downloaded
file, it copies itself to %LOCALAPPDATA%\\PhishGuard\\PhishGuard.exe, adds
Desktop and Start menu shortcuts, and opens the installed copy. No Python and
no install.bat needed.

    PhishGuard.exe               open the window (installing first if needed)
    PhishGuard.exe --background  one scan, used by the scheduled task
    PhishGuard.exe --uninstall   remove PhishGuard
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
APP_NAME = "PhishGuard"


def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def install_dir() -> Path:
    base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    return Path(base) / APP_NAME


def installed_exe() -> Path:
    return install_dir() / f"{APP_NAME}.exe"


def _ps_quote(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def _special_folder(name: str, fallback: Path) -> Path:
    out = subprocess.run(
        ["powershell", "-NoProfile", "-Command", f"[Environment]::GetFolderPath('{name}')"],
        capture_output=True, text=True, creationflags=NO_WINDOW)
    return Path(out.stdout.strip() or fallback)


def shortcut_paths() -> dict[str, Path]:
    home = Path.home()
    desktop = _special_folder("Desktop", home / "Desktop")
    programs = _special_folder("Programs", home / "AppData/Roaming/Microsoft/Windows/Start Menu/Programs")
    return {
        "desktop": desktop / f"{APP_NAME}.lnk",
        "start": programs / f"{APP_NAME}.lnk",
        "uninstall": programs / f"Uninstall {APP_NAME}.lnk",
    }


def make_shortcut(link: Path, target: Path, arguments: str = "") -> bool:
    link.parent.mkdir(parents=True, exist_ok=True)
    script = (
        "$s=(New-Object -ComObject WScript.Shell).CreateShortcut(" + _ps_quote(str(link)) + ");"
        "$s.TargetPath=" + _ps_quote(str(target)) + ";"
        "$s.Arguments=" + _ps_quote(arguments) + ";"
        "$s.WorkingDirectory=" + _ps_quote(str(target.parent)) + ";"
        "$s.IconLocation=" + _ps_quote(str(target) + ",0") + ";"
        f"$s.Description='{APP_NAME}';$s.Save()"
    )
    r = subprocess.run(["powershell", "-NoProfile", "-Command", script],
                       capture_output=True, text=True, creationflags=NO_WINDOW)
    return r.returncode == 0


def _message(title: str, text: str, error: bool = False) -> None:
    try:
        from tkinter import Tk, messagebox
        root = Tk()
        root.withdraw()
        (messagebox.showerror if error else messagebox.showinfo)(title, text)
        root.destroy()
    except Exception:
        pass


def install_self() -> bool:
    """Copy the running .exe into place and add shortcuts.

    Returns True if this process should continue and open the window,
    False if it handed off to the installed copy (or failed) and should exit.
    """
    me = Path(sys.executable).resolve()
    target = installed_exe()
    if target.exists() and me == target.resolve():
        return True

    target.parent.mkdir(parents=True, exist_ok=True)
    for attempt in range(10):          # the scheduled scan may be using the old copy
        try:
            shutil.copy2(me, target)
            break
        except PermissionError:
            time.sleep(1)
    else:
        _message(APP_NAME, "PhishGuard is already open or busy. Close the PhishGuard "
                           "window, wait a few seconds, and try again.", error=True)
        return False

    links = shortcut_paths()
    make_shortcut(links["desktop"], target)
    make_shortcut(links["start"], target)
    make_shortcut(links["uninstall"], target, "--uninstall")

    subprocess.Popen([str(target)], cwd=str(target.parent))
    return False


def uninstall() -> int:
    from . import config, scheduler

    from tkinter import Tk, messagebox
    root = Tk()
    root.withdraw()
    if not messagebox.askyesno(APP_NAME, "Remove PhishGuard from this PC?\n\n"
                                         "Your emails are not touched."):
        root.destroy()
        return 0

    scheduler.turn_off()
    settings = config.load_settings()
    if settings.email:
        config.delete_password(settings.email)
    shutil.rmtree(config.app_dir(), ignore_errors=True)
    for link in shortcut_paths().values():
        try:
            link.unlink(missing_ok=True)
        except OSError:
            pass

    messagebox.showinfo(APP_NAME, "PhishGuard has been removed.\n\n"
                                  f'Anything already in the "{settings.folder}" folder in Gmail '
                                  "stays there. Move it back or delete the label in Gmail if you like.")
    root.destroy()

    # A running .exe can't delete itself, so ask Windows to do it once we've exited.
    folder = install_dir()
    if folder.exists():
        subprocess.Popen(
            f'cmd /c ping -n 4 127.0.0.1 >nul & rmdir /s /q "{folder}"',
            creationflags=NO_WINDOW)
    return 0


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if "--background" in args:
        from .auto import run_background
        return run_background()
    if "--uninstall" in args:
        return uninstall()
    if is_frozen() and sys.platform.startswith("win") and not install_self():
        return 0
    from .gui import main as gui_main
    gui_main()
    return 0
