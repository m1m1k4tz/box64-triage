# SPDX-License-Identifier: MIT
"""Unit tests for box64-triage pr-test out-of-tree PR regression harness."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from box64_triage.builder import BuildResult
from box64_triage.cli import build_parser
from box64_triage.pr_test import (
    CTestSummary,
    parse_ctest_output,
    render_pr_test_markdown,
    run_pr_regression_test,
)


def _init_two_commit_git_repo(repo: Path) -> tuple[str, str]:
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-b", "main"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(repo), check=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=str(repo), check=True)

    (repo / "CMakeLists.txt").write_text("cmake_minimum_required(VERSION 3.16)\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=str(repo), check=True)
    subprocess.run(["git", "commit", "-m", "base commit"], cwd=str(repo), check=True, capture_output=True)
    base_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=str(repo), text=True).strip()

    subprocess.run(["git", "checkout", "-b", "pr-branch"], cwd=str(repo), check=True, capture_output=True)
    (repo / "feature.c").write_text("int f(void) { return 42; }\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=str(repo), check=True)
    subprocess.run(["git", "commit", "-m", "pr commit"], cwd=str(repo), check=True, capture_output=True)
    head_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=str(repo), text=True).strip()

    subprocess.run(["git", "checkout", "main"], cwd=str(repo), check=True, capture_output=True)
    return base_sha, head_sha


class TestPrRegressionHarness(unittest.TestCase):
    def test_parse_ctest_output(self) -> None:
        sample = """\
Test project /tmp/build
    Start 1: test01
1/3 Test #1: test01 ...........................   Passed    0.05 sec
    Start 2: test02
2/3 Test #2: test02 ...........................***Failed    0.04 sec
    Start 3: test03
3/3 Test #3: test03 ...........................   Passed    0.02 sec

67% tests passed, 1 tests failed out of 3

Total Test time (real) =   0.12 sec

The following tests FAILED:
\t  2 - test02 (Failed)
Errors while running CTest
"""
        res = parse_ctest_output(sample, returncode=8, elapsed_sec=0.12)
        self.assertEqual(res.total, 3)
        self.assertEqual(res.passed, 2)
        self.assertEqual(res.failed, 1)
        self.assertEqual(res.failed_tests, ["test02"])

    def test_cli_parses_pr_test_flags(self) -> None:
        parser = build_parser()
        args = parser.parse_args(
            [
                "pr-test",
                "--pr",
                "4962",
                "--box64-repo",
                "/tmp/box64",
                "--arch",
                "rv64",
                "--box32",
                "--ctest-regex",
                "test0[1-5]",
                "--bench-kernels",
                "alu_flags_loop",
                "--format",
                "json",
            ]
        )
        self.assertEqual(args.command, "pr-test")
        self.assertEqual(args.pr, 4962)
        self.assertTrue(args.box32)
        self.assertEqual(args.ctest_regex, "test0[1-5]")
        self.assertEqual(args.bench_kernels, "alu_flags_loop")

    def test_run_pr_regression_test_isolated_base_vs_head(self) -> None:
        with tempfile.TemporaryDirectory(prefix="box64-pr-unit-") as td:
            td_p = Path(td)
            repo = td_p / "box64"
            work = td_p / "work"
            base_sha, head_sha = _init_two_commit_git_repo(repo)

            def _fake_build(src_dir, build_dir, **kwargs):
                Path(build_dir).mkdir(parents=True, exist_ok=True)
                bin_path = Path(build_dir) / "box64"
                bin_path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                return BuildResult(
                    box64_repo=str(src_dir),
                    build_dir=str(build_dir),
                    box64_bin=str(bin_path),
                    arch=kwargs.get("arch") or "x86_64",
                    used_ninja=True,
                    used_mold=True,
                    used_ccache=True,
                    configure_cmd=["cmake"],
                    configure_seconds=0.1,
                    build_seconds=0.2,
                    returncode=0,
                    box32=bool(kwargs.get("box32")),
                )

            def _fake_ctest(build_dir: Path, **_kwargs):
                # Base fails test_strtold, PR head fixes it -> verdict == "improved"
                if build_dir.name == "build-base":
                    return CTestSummary(
                        returncode=8,
                        total=2,
                        passed=1,
                        failed=1,
                        failed_tests=["test_strtold"],
                        elapsed_sec=0.5,
                        stdout_tail="",
                    )
                return CTestSummary(
                    returncode=0,
                    total=2,
                    passed=2,
                    failed=0,
                    failed_tests=[],
                    elapsed_sec=0.5,
                    stdout_tail="",
                )

            with (
                mock.patch("box64_triage.pr_test.configure_and_build_agent", side_effect=_fake_build),
                mock.patch("box64_triage.pr_test._run_ctest", side_effect=_fake_ctest),
            ):
                rep = run_pr_regression_test(
                    repo,
                    base_ref="main",
                    head_ref="pr-branch",
                    work_dir=work,
                    arch="x86_64",
                    box32=True,
                )

            self.assertEqual(rep["base_sha"], base_sha)
            self.assertEqual(rep["head_sha"], head_sha)
            self.assertEqual(rep["status"], "pass")
            self.assertEqual(rep["verdict"], "improved")
            self.assertEqual(rep["ctest"]["newly_fixed"], ["test_strtold"])
            self.assertEqual(rep["ctest"]["newly_failed"], [])
            # Ensure original repo stayed untouched on main
            cur_branch = subprocess.check_output(
                ["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=str(repo), text=True
            ).strip()
            self.assertEqual(cur_branch, "main")

            md = render_pr_test_markdown(rep)
            self.assertIn("improved", md)
            self.assertIn("test_strtold", md)


if __name__ == "__main__":
    unittest.main()
