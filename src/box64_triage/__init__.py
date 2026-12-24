# SPDX-License-Identifier: MIT
"""Automated RCA triage router and fast agent build layer for Box64."""

from .bisector import BisectEntry, BisectResult, bisect_dynarec_flags
from .builder import BuildResult, configure_and_build_agent, generate_warm_wine_script
from .classifier import BaselineCapture, CrashClassification, capture_baseline, classify_log
from .report import render_rca_markdown, write_rca_bundle
from .router import TriageBundle, run_triage_pipeline, run_wrapper_pipeline

__all__ = [
    "BaselineCapture",
    "BisectEntry",
    "BisectResult",
    "BuildResult",
    "CrashClassification",
    "TriageBundle",
    "bisect_dynarec_flags",
    "capture_baseline",
    "classify_log",
    "configure_and_build_agent",
    "generate_warm_wine_script",
    "render_rca_markdown",
    "run_triage_pipeline",
    "run_wrapper_pipeline",
    "write_rca_bundle",
]
