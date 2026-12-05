"""Pytest configuration ensuring workspace root and SDK are importable."""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
SDK_DIR = ROOT / "sdk"

for entry in (str(ROOT), str(SDK_DIR)):
    if entry not in sys.path:
        sys.path.insert(0, entry)
