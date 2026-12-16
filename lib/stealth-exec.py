#!/usr/bin/env python3
"""Protected launcher: one validated command string, or sapper plus typed argv."""
import sys
from pathlib import Path

# Resolve the protected sibling even when this entrypoint is a symlink in bin/.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from stealth_policy import execute_main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(execute_main(sys.argv[1:]))
