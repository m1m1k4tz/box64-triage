# SPDX-License-Identifier: MIT
"""Unit tests for the CUDA / NVML / ROCm mock-native runtime E2E suite."""

from __future__ import annotations

import json
from pathlib import Path
from unittest import mock

import pytest

from box64_triage import cli
from box64_triage.gpu_suite import (
    GPU_PROBES,
    GpuCaseResult,
    GpuSuiteReport,
    format_gpu_report,
    resolve_host_compiler,
    run_gpu_suite,
)


def test_gpu_probes_cover_cuda_nvml_and_rocm() -> None:
    expected = {
        "cuda_procaddr_versioned",
        "cuda_procaddr_v1_arity",
        "cuda_export_table",
        "cuda_callbacks",
        "cuda_occupancy_callback",
        "nvml_compat",
        "rocm_hip_hsa_load",
    }
    assert expected.issubset(set(GPU_PROBES.keys()))
    for name, meta in GPU_PROBES.items():
        assert meta["description"], name
        assert f"PASS: {name}" in meta["source"]


def test_run_gpu_suite_rejects_unknown_case(tmp_path: Path) -> None:
    fake_box = tmp_path / "box64"
    fake_box.write_text("", encoding="utf-8")
    with pytest.raises(ValueError, match="Unknown GPU probe"):
        run_gpu_suite(fake_box, cases=["nonexistent_probe"])


def test_resolve_host_compiler_selects_arch_tool() -> None:
    with mock.patch("box64_triage.gpu_suite.shutil.which") as m_which:
        m_which.side_effect = lambda name: "/usr/bin/" + name if name == "aarch64-linux-gnu-gcc" else None
        assert resolve_host_compiler("arm64") == "/usr/bin/aarch64-linux-gnu-gcc"


def test_format_gpu_report_summarizes_pass_and_fail() -> None:
    rep = GpuSuiteReport(
        box64_bin="/tmp/box64",
        arch="rv64",
        results=[
            GpuCaseResult(
                name="cuda_procaddr_v1_arity",
                description="v1 arity",
                passed=True,
                returncode=0,
                duration_s=0.12,
                stdout="PASS: cuda_procaddr_v1_arity",
                stderr="",
            ),
            GpuCaseResult(
                name="rocm_hip_hsa_load",
                description="rocm load",
                passed=False,
                returncode=1,
                duration_s=0.05,
                stdout="",
                stderr="FAIL: ROCm native wrappers unavailable",
            ),
        ],
    )
    assert not rep.passed
    text = format_gpu_report(rep)
    assert "cuda_procaddr_v1_arity" in text
    assert "FAIL: ROCm native wrappers unavailable" in text
    assert "Summary: 1/2 passed" in text


def test_cli_gpu_test_json_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    fake_box = tmp_path / "box64"
    fake_box.write_text("", encoding="utf-8")
    out_json = tmp_path / "gpu.json"
    fake_report = GpuSuiteReport(
        box64_bin=str(fake_box),
        arch="x86_64",
        results=[
            GpuCaseResult(
                name="cuda_procaddr_v1_arity",
                description="v1 arity",
                passed=True,
                returncode=0,
                duration_s=0.04,
                stdout="PASS: cuda_procaddr_v1_arity",
                stderr="",
            )
        ],
    )
    with mock.patch("box64_triage.cli.run_gpu_suite", return_value=fake_report) as m_run:
        rc = cli.main(
            [
                "gpu-test",
                "--box64",
                str(fake_box),
                "--arch",
                "x86_64",
                "--cases",
                "cuda_procaddr_v1_arity",
                "--format",
                "json",
                "-o",
                str(out_json),
            ]
        )
    assert rc == 0
    m_run.assert_called_once()
    payload = json.loads(capsys.readouterr().out)
    assert payload["passed"] is True
    assert json.loads(out_json.read_text(encoding="utf-8"))["arch"] == "x86_64"
