"""PhishGuard: spot phishing emails."""
from .detector import analyze, Result

__all__ = ["analyze", "Result"]
