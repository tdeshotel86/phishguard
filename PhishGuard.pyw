"""Double-click to open the PhishGuard window."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from phishguard.gui import main  # noqa: E402

main()
