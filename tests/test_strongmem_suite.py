# SPDX-License-Identifier: MIT
"""Unit tests for the STRONGMEM (#5027/#4606) E2E verification suite."""

from __future__ import annotations

import json
from pathlib import Path
from unittest import mock

import pytest

from box64_triage import cli
from box64_triage.strongmem_suite import (
    StrongmemCaseResult,
    StrongmemReport,
    count_barriers,
    extract_block_for_addr,
    format_strongmem_report,
)


def test_extract_block_and_count_barriers_arm64() -> None:
    dump = """
Emitted 2 instructions, size 16 from 0x401000
0x401000: 8b 07 mov eax, [rdi]
    DMB ISHLD
    LDR W0, [X1]
0x401002: 8b 16 mov edx, [rsi]
    DMB ISHLD
    LDR W2, [X3]
----
Emitted 2 instructions, size 16 from 0x401020
0x401020: 89 17 mov [rdi], edx
    DMB ISHLD
    STR W2, [X1]
    DMB ISHST
----
"""
    rblk = extract_block_for_addr(dump, "0x401000")
    sblk = extract_block_for_addr(dump, "0x401020")
    assert count_barriers(rblk, "arm64")["dmb_ishld"] == 2
    assert count_barriers(sblk, "arm64")["dmb_ishst"] == 1


def test_count_barriers_rv64() -> None:
    blk = "Emitted 2 instructions from 0x401000\n  FENCE\n  LW a0, 0(a1)\n  FENCE\n"
    assert count_barriers(blk, "rv64")["fence"] == 2


def test_format_strongmem_report() -> None:
    rep = StrongmemReport(
        box64_bin="/tmp/box64",
        arch="rv64",
        results=[
            StrongmemCaseResult("sm3_read_barrier", True, 0, 0.2, "ok", {"fence": 2}),
            StrongmemCaseResult("sm3_store_end_barrier", False, 0, 0.2, "missing", {"fence": 1}),
        ],
    )
    assert not rep.passed
    out = format_strongmem_report(rep)
    assert "sm3_read_barrier" in out
    assert "Summary: 1/2 passed" in out


def test_cli_strongmem_test_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    fake_box = tmp_path / "box64"
    fake_box.write_text("", encoding="utf-8")
    fake_rep = StrongmemReport(
        box64_bin=str(fake_box),
        arch="rv64",
        results=[StrongmemCaseResult("sm3_read_barrier", True, 0, 0.1, "ok", {"fence": 2})],
    )
    with mock.patch("box64_triage.cli.run_strongmem_suite", return_value=fake_rep):
        rc = cli.main(["strongmem-test", "--box64", str(fake_box), "--arch", "rv64", "--format", "json"])
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["passed"] is True
