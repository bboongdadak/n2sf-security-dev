"""University information combination. Importing does not initiate network access."""

from .engine import analyze, evaluate
from .policy import classify

__all__ = ["analyze", "evaluate", "classify"]
