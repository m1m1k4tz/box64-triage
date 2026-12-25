# SPDX-License-Identifier: MIT
"""Automated RCA triage router and fast agent build layer for Box64."""

from .bench import (
    MICRO_KERNELS,
    MicroKernelSpec,
    compare_bench_reports,
    parse_dynarec_block_stats,
    parse_dynarec_missing_opcodes,
    render_bench_markdown,
    resolve_micro_kernels,
    run_macro_bench,
    run_micro_bench,
)
from .bisector import BisectEntry, BisectResult, bisect_dynarec_flags
from .box32_suite import (
    BOX32_PROBES,
    Box32CaseResult,
    Box32ProbeSpec,
    compile_box32_probe,
    detect_i386_compiler,
    run_box32_regression_suite,
)
from .builder import BuildResult, configure_and_build_agent, generate_warm_wine_script
from .classifier import BaselineCapture, CrashClassification, capture_baseline, classify_log
from .pr_test import (
    CTestSummary,
    parse_ctest_output,
    render_pr_test_markdown,
    run_pr_regression_test,
)
from .report import render_rca_markdown, write_rca_bundle
from .router import TriageBundle, run_triage_pipeline, run_wrapper_pipeline

__all__ = [
    "BOX32_PROBES",
    "BaselineCapture",
    "BisectEntry",
    "BisectResult",
    "Box32CaseResult",
    "Box32ProbeSpec",
    "BuildResult",
    "CTestSummary",
    "CrashClassification",
    "MICRO_KERNELS",
    "MicroKernelSpec",
    "TriageBundle",
    "bisect_dynarec_flags",
    "capture_baseline",
    "classify_log",
    "compare_bench_reports",
    "compile_box32_probe",
    "configure_and_build_agent",
    "detect_i386_compiler",
    "generate_warm_wine_script",
    "parse_ctest_output",
    "parse_dynarec_block_stats",
    "parse_dynarec_missing_opcodes",
    "render_bench_markdown",
    "render_pr_test_markdown",
    "render_rca_markdown",
    "resolve_micro_kernels",
    "run_box32_regression_suite",
    "run_macro_bench",
    "run_micro_bench",
    "run_pr_regression_test",
    "run_triage_pipeline",
    "run_wrapper_pipeline",
    "write_rca_bundle",
]
