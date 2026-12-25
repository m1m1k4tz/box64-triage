# SPDX-License-Identifier: MIT
"""Phase 2 Step 2: Deterministic Box64 DynaRec flag-matrix bisection."""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import subprocess
import time

DEFAULT_BISECT_MATRIX: list[tuple[str, dict[str, str], str]] = [
    ("DYNAREC=0", {"BOX64_DYNAREC": "0"}, "Interpreter-only isolation (DynaRec disabled)"),
    ("STRONGMEM=2", {"BOX64_DYNAREC_STRONGMEM": "2"}, "Strong memory ordering (scalar + SIMD barriers)"),
    ("SAFEFLAGS=2", {"BOX64_DYNAREC_SAFEFLAGS": "2"}, "Conservative inter-block flag preservation"),
    ("BIGBLOCK=0", {"BOX64_DYNAREC_BIGBLOCK": "0"}, "Single-basic-block translation (no cross-jump fusion)"),
]


@dataclass(frozen=True)
class BisectEntry:
    """Result of running a single flag-matrix configuration."""

    label: str
    env_overrides: dict[str, str]
    description: str
    returncode: int
    passed: bool
    timed_out: bool
    duration_seconds: float
    stderr_log: str

    def to_dict(self) -> dict[str, object]:
        return {
            "label": self.label,
            "env_overrides": self.env_overrides,
            "description": self.description,
            "returncode": self.returncode,
            "passed": self.passed,
            "timed_out": self.timed_out,
            "duration_seconds": round(self.duration_seconds, 3),
            "stderr_log": self.stderr_log,
        }


@dataclass(frozen=True)
class BisectResult:
    """Outcome of sweeping the DynaRec bisection matrix."""

    is_dynarec_bug: bool
    masking_flags: list[str] = field(default_factory=list)
    likely_subsystem: str = "unknown"
    entries: list[BisectEntry] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "is_dynarec_bug": self.is_dynarec_bug,
            "masking_flags": self.masking_flags,
            "likely_subsystem": self.likely_subsystem,
            "entries": [e.to_dict() for e in self.entries],
        }


def _infer_dynarec_subsystem(masking_flags: list[str]) -> str:
    if not masking_flags:
        return "interpreter_or_guest_bug"
    if "ALIGNED_ATOMICS=1" in masking_flags:
        return "unaligned_atomics_box32"
    if "STRONGMEM=2" in masking_flags:
        return "memory_ordering_strongmem"
    if "SAFEFLAGS=2" in masking_flags:
        return "flag_liveness_safeflags"
    if "NATIVEFLAGS=0" in masking_flags:
        return "nativeflags_fusion"
    if "BIGBLOCK=0" in masking_flags:
        return "cross_block_bigblock_or_cache"
    if "DYNAREC=0" in masking_flags:
        return "dynarec_opcode_or_state_divergence"
    return "dynarec_other"


def default_bisect_matrix_for_arch(
    target_arch: str | None = None,
    *,
    is_box32: bool = False,
) -> list[tuple[str, dict[str, str], str]]:
    """Return the default bisection matrix, adding ALIGNED_ATOMICS=1 for Box32 and NATIVEFLAGS=0 on RV64/LA64/PPC64LE."""
    steps = list(DEFAULT_BISECT_MATRIX)
    if is_box32:
        steps.insert(
            2,
            (
                "ALIGNED_ATOMICS=1",
                {"BOX64_DYNAREC_ALIGNED_ATOMICS": "1"},
                "Aligned atomics isolation (32-bit x86 unaligned LOCK prefixes)",
            ),
        )
    if target_arch in ("rv64", "la64", "ppc64le"):
        steps.insert(
            len(steps) - 1,
            (
                "NATIVEFLAGS=0",
                {"BOX64_DYNAREC_NATIVEFLAGS": "0"},
                "Disable native flags fusion (isolates RV64/LA64/PPC64LE nativeflags bugs)",
            ),
        )
    return steps


def bisect_dynarec_flags(
    box64_bin: str | Path,
    target_cmd: list[str],
    out_dir: str | Path,
    *,
    exec_prefix: list[str] | None = None,
    target_arch: str | None = None,
    is_box32: bool = False,
    base_env: dict[str, str] | None = None,
    matrix: list[tuple[str, dict[str, str], str]] | None = None,
    timeout: float = 60.0,
) -> BisectResult:
    """Sweep DYNAREC=0 -> STRONGMEM=2 -> (ALIGNED_ATOMICS=1) -> SAFEFLAGS=2 -> (NATIVEFLAGS=0) -> BIGBLOCK=0."""
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    steps = (
        matrix
        if matrix is not None
        else default_bisect_matrix_for_arch(target_arch, is_box32=is_box32)
    )
    entries: list[BisectEntry] = []

    for idx, (label, overrides, desc) in enumerate(steps, start=1):
        env = os.environ.copy()
        env["BOX64_NOBANNER"] = "1"
        env["BOX64_SHOWSEGV"] = "1"
        if base_env:
            env.update(base_env)
        env.update(overrides)

        safe_label = label.lower().replace("=", "_")
        log_file = out_path / f"bisect_{idx}_{safe_label}.stderr.log"
        t0 = time.monotonic()
        timed_out = False
        try:
            proc = subprocess.run(
                [*(exec_prefix or []), str(box64_bin), *target_cmd],
                env=env,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=timeout,
            )
            rc = proc.returncode
            stderr_text = proc.stderr or proc.stdout
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            rc = 124
            stderr_text = (
                (exc.stderr or b"").decode("utf-8", errors="replace")
                if isinstance(exc.stderr, bytes)
                else (exc.stderr or "")
            )
        dur = time.monotonic() - t0
        log_file.write_text(stderr_text, encoding="utf-8")

        entries.append(
            BisectEntry(
                label=label,
                env_overrides=overrides,
                description=desc,
                returncode=rc,
                passed=(rc == 0 and not timed_out),
                timed_out=timed_out,
                duration_seconds=dur,
                stderr_log=str(log_file),
            )
        )

        # If interpreter-only (DYNAREC=0) STILL fails, stop early—skip remaining DynaRec knobs.
        if label == "DYNAREC=0" and not entries[-1].passed:
            break

    masking = [e.label for e in entries if e.passed]
    dynarec0_passed = any(e.label == "DYNAREC=0" and e.passed for e in entries)
    is_dynarec = dynarec0_passed or bool(masking)
    subsystem = _infer_dynarec_subsystem(masking)

    return BisectResult(
        is_dynarec_bug=is_dynarec,
        masking_flags=masking,
        likely_subsystem=subsystem,
        entries=entries,
    )
