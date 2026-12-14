"""Run by Windows Task Scheduler every few minutes. No window appears."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from phishguard.auto import run_background  # noqa: E402

sys.exit(run_background())
