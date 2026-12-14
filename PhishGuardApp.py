"""Entry point for the standalone PhishGuard.exe (see build_exe.bat)."""
import sys

from phishguard.winapp import main

sys.exit(main())
