#!/usr/bin/env python3
"""Canonical executable: python referee_services.py serve --arena ... --referee ..."""
from pathlib import Path
import sys

LIB = str(Path(__file__).resolve().parents[1] / "lib")
if LIB not in sys.path:
    sys.path.insert(0, LIB)

from referee_service import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
