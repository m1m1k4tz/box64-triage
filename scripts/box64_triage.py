#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Standalone CLI entrypoint for box64-triage."""

from __future__ import annotations

import sys
from pathlib import Path

_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from box64_triage.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
