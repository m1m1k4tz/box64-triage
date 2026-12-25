#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Standalone CLI entrypoint for box64-triage."""

from __future__ import annotations

import os
import sys
from pathlib import Path

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
sys.path = [p for p in sys.path if os.path.abspath(p or ".") != _SCRIPT_DIR]
_SRC = str(Path(__file__).resolve().parent.parent / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from box64_triage.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
