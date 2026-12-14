"""Turn the background scan on and off with Windows Task Scheduler.

The task runs `pythonw phishguard_background.pyw` (or `PhishGuard.exe --background`
for the standalone app) every few minutes while you're signed in to Windows.
Neither opens a terminal window.
"""

from __future__ import annotations

import getpass
import os
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape

TASK_NAME = "PhishGuard"
ROOT = Path(__file__).resolve().parent.parent
BACKGROUND_SCRIPT = ROOT / "phishguard_background.pyw"
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def is_windows() -> bool:
    return sys.platform.startswith("win")


def pythonw() -> str:
    exe = Path(sys.executable)
    candidate = exe.with_name("pythonw.exe")
    return str(candidate if candidate.exists() else exe)


def background_command() -> tuple[str, str, str]:
    """What the scheduled task runs: the standalone .exe, or pythonw + script."""
    if getattr(sys, "frozen", False):
        exe = Path(sys.executable).resolve()
        return str(exe), "--background", str(exe.parent)
    return pythonw(), f'"{BACKGROUND_SCRIPT}"', str(ROOT)


def _schtasks(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["schtasks", *args], capture_output=True, text=True,
                          creationflags=NO_WINDOW)


def task_xml(interval_minutes: int) -> str:
    user = os.environ.get("USERDOMAIN", "") + "\\" + getpass.getuser() if is_windows() else getpass.getuser()
    start = datetime.now().replace(second=0, microsecond=0).isoformat()
    command, arguments, workdir = background_command()
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>PhishGuard: moves phishing emails out of your inbox.</Description></RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{escape(user)}</UserId>
      <Delay>PT1M</Delay>
      <Repetition><Interval>PT{interval_minutes}M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition>
    </LogonTrigger>
    <TimeTrigger>
      <Enabled>true</Enabled>
      <StartBoundary>{start}</StartBoundary>
      <Repetition><Interval>PT{interval_minutes}M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition>
    </TimeTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{escape(user)}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>true</RunOnlyIfNetworkAvailable>
    <ExecutionTimeLimit>PT10M</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{escape(command)}</Command>
      <Arguments>{escape(arguments)}</Arguments>
      <WorkingDirectory>{escape(workdir)}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"""


def turn_on(interval_minutes: int = 5) -> None:
    if not is_windows():
        raise RuntimeError("Automatic scanning is set up for Windows only right now.")
    with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False, encoding="utf-16") as f:
        f.write(task_xml(max(1, int(interval_minutes))))
        xml_path = f.name
    try:
        r = _schtasks("/Create", "/F", "/TN", TASK_NAME, "/XML", xml_path)
    finally:
        os.unlink(xml_path)
    if r.returncode != 0:
        raise RuntimeError("Windows wouldn't create the scheduled task: " + (r.stderr or r.stdout).strip())


def turn_off() -> None:
    if is_windows() and is_on():
        _schtasks("/Delete", "/F", "/TN", TASK_NAME)


def is_on() -> bool:
    return is_windows() and _schtasks("/Query", "/TN", TASK_NAME).returncode == 0
