# SPDX-License-Identifier: MIT
"""Automated out-of-tree exact-base vs. PR-head regression harness for Box64."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
import shutil
import subprocess
import time
from typing import Sequence

from .bench import run_micro_bench
from .builder import configure_and_build_agent
from .router import BOX32_AB_PRESETS, run_ab_pipeline

DEFAULT_UPSTREAM_URL = "https://github.com/ptitSeb/box64.git"

_CTEST_SUMMARY_RE = re.compile(
    r"(\d+)%\s+tests\s+passed,\s+(\d+)\s+tests?\s+failed\s+out\s+of\s+(\d+)"
)
_CTEST_FAILED_ITEM_RE = re.compile(r"^\s*\d+\s*-\s*([^\s(]+)")


@dataclass(frozen=True)
class CTestSummary:
    returncode: int
    total: int
    passed: int
    failed: int
    failed_tests: list[str]
    elapsed_sec: float
    stdout_tail: str

    def to_dict(self) -> dict[str, object]:
        return {
            "returncode": self.returncode,
            "total": self.total,
            "passed": self.passed,
            "failed": self.failed,
            "failed_tests": list(self.failed_tests),
            "elapsed_sec": round(self.elapsed_sec, 3),
        }


def parse_ctest_output(output: str, *, returncode: int, elapsed_sec: float = 0.0) -> CTestSummary:
    """Parse `ctest --output-on-failure` summary and failed test names."""
    total = 0
    failed = 0
    passed = 0
    m = _CTEST_SUMMARY_RE.search(output)
    if m:
        failed = int(m.group(2))
        total = int(m.group(3))
        passed = max(0, total - failed)

    failed_tests: list[str] = []
    in_failed_section = False
    for line in output.splitlines():
        if "The following tests FAILED:" in line:
            in_failed_section = True
            continue
        if in_failed_section:
            if not line.strip() or line.startswith("Errors while running CTest"):
                in_failed_section = False
                continue
            mf = _CTEST_FAILED_ITEM_RE.match(line)
            if mf:
                failed_tests.append(mf.group(1))

    if failed == 0 and failed_tests:
        failed = len(failed_tests)
    tail_lines = output.splitlines()[-30:]
    return CTestSummary(
        returncode=returncode,
        total=total,
        passed=passed,
        failed=failed,
        failed_tests=failed_tests,
        elapsed_sec=elapsed_sec,
        stdout_tail="\n".join(tail_lines),
    )


def _run_git(args: Sequence[str], *, cwd: Path | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        check=False,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"git {' '.join(args)} failed (rc={proc.returncode}): {(proc.stderr or proc.stdout).strip()}"
        )
    return proc


def _prepare_checkout(
    box64_repo: Path,
    dest_dir: Path,
    ref: str,
    *,
    fetch_url: str | None = None,
    fetch_refspec: str | None = None,
) -> str:
    """Create or refresh an isolated shared clone at `dest_dir` checked out to `ref`."""
    if not (dest_dir / ".git").exists():
        if dest_dir.exists():
            shutil.rmtree(dest_dir)
        dest_dir.parent.mkdir(parents=True, exist_ok=True)
        _run_git(["clone", "--shared", "--no-checkout", str(box64_repo), str(dest_dir)])

    if fetch_url and fetch_refspec:
        _run_git(["fetch", "--force", fetch_url, fetch_refspec], cwd=dest_dir)

    rev = _run_git(["rev-parse", "--verify", f"{ref}^{{commit}}"], cwd=dest_dir, check=False)
    if rev.returncode != 0:
        rev = _run_git(["rev-parse", "--verify", f"origin/{ref}^{{commit}}"], cwd=dest_dir)
    target_sha = rev.stdout.strip()
    _run_git(["checkout", "--force", "--detach", target_sha], cwd=dest_dir)
    sha = _run_git(["rev-parse", "HEAD"], cwd=dest_dir).stdout.strip()
    return sha


def _run_ctest(
    build_dir: Path,
    *,
    ctest_regex: str | None = None,
    jobs: int | None = None,
    timeout: float = 300.0,
) -> CTestSummary:
    cmd = ["ctest", "--output-on-failure"]
    if jobs and jobs > 1:
        cmd.extend(["-j", str(jobs)])
    if ctest_regex:
        cmd.extend(["-R", ctest_regex])
    t0 = time.perf_counter()
    proc = subprocess.run(
        cmd,
        cwd=str(build_dir),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
        timeout=timeout,
        check=False,
    )
    return parse_ctest_output(
        proc.stdout or "",
        returncode=proc.returncode,
        elapsed_sec=time.perf_counter() - t0,
    )


def run_pr_regression_test(
    box64_repo: str | Path,
    *,
    pr_number: int | None = None,
    remote_url: str = DEFAULT_UPSTREAM_URL,
    base_ref: str | None = None,
    head_ref: str | None = None,
    work_dir: str | Path | None = None,
    arch: str | None = None,
    box32: bool = False,
    c_compiler: str | None = None,
    c_flags: str = "-O1 -g1",
    jobs: int | None = None,
    cmake_args: Sequence[str] = (),
    run_ctest: bool = True,
    ctest_regex: str | None = None,
    ctest_timeout: float = 300.0,
    asm: str | None = None,
    hex_bytes: str | None = None,
    box32_preset: str | None = None,
    bench_kernels: str | None = None,
    rv64_profile: str | None = None,
    rv64_profiles: str | None = None,
    nativeflags: int | None = None,
    tools_root: str | Path | None = None,
    timeout: float = 120.0,
) -> dict[str, object]:
    """Automate out-of-tree exact-base vs. PR-head clone, build, ctest, and optional A/B or bench diff."""
    repo = Path(box64_repo).resolve()
    if not (repo / ".git").exists():
        raise FileNotFoundError(f"{repo} is not a git repository")
    if pr_number is None and not head_ref:
        raise ValueError("Provide either pr_number or head_ref")

    tag = f"pr-{pr_number}" if pr_number is not None else "refs"
    root = Path(work_dir) if work_dir else Path(f"/tmp/box64-pr-test-{tag}")
    src_head = root / "src-head"
    src_base = root / "src-base"
    build_base = root / "build-base"
    build_head = root / "build-head"

    fetch_url = remote_url if pr_number is not None else None
    fetch_refspec = f"pull/{pr_number}/head:refs/heads/pr-{pr_number}" if pr_number is not None else None
    resolved_head_ref = f"refs/heads/pr-{pr_number}" if pr_number is not None else str(head_ref)

    head_sha = _prepare_checkout(
        repo,
        src_head,
        resolved_head_ref,
        fetch_url=fetch_url,
        fetch_refspec=fetch_refspec,
    )

    if base_ref:
        resolved_base_ref = base_ref
    else:
        # Prefer merge-base against local main/HEAD when available, falling back to first parent (HEAD~1).
        mb = _run_git(["merge-base", "HEAD", "origin/main"], cwd=src_head, check=False)
        if mb.returncode == 0 and mb.stdout.strip() and mb.stdout.strip() != head_sha:
            resolved_base_ref = mb.stdout.strip()
        else:
            parent = _run_git(["rev-parse", "HEAD^1"], cwd=src_head)
            resolved_base_ref = parent.stdout.strip()

    base_sha = _prepare_checkout(
        repo,
        src_base,
        resolved_base_ref,
        fetch_url=fetch_url if not _run_git(["cat-file", "-e", f"{resolved_base_ref}^{{commit}}"], cwd=repo, check=False).returncode == 0 else None,
        fetch_refspec=fetch_refspec if not _run_git(["cat-file", "-e", f"{resolved_base_ref}^{{commit}}"], cwd=repo, check=False).returncode == 0 else None,
    )

    # Also ensure src_base has commits fetched from src_head if base_sha came only from the PR fetch.
    if base_sha == "":
        raise RuntimeError(f"Failed to resolve base commit {resolved_base_ref!r}")

    build_res_base = configure_and_build_agent(
        src_base,
        build_base,
        arch=arch,
        c_compiler=c_compiler,
        c_flags=c_flags,
        jobs=jobs,
        extra_cmake_args=list(cmake_args),
        box32=box32,
    )
    build_res_head = configure_and_build_agent(
        src_head,
        build_head,
        arch=arch,
        c_compiler=c_compiler,
        c_flags=c_flags,
        jobs=jobs,
        extra_cmake_args=list(cmake_args),
        box32=box32,
    )

    report: dict[str, object] = {
        "mode": "pr_regression_test",
        "pr_number": pr_number,
        "box64_repo": str(repo),
        "work_dir": str(root),
        "arch": build_res_head.arch,
        "box32": box32,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "base_build": build_res_base.to_dict(),
        "head_build": build_res_head.to_dict(),
    }

    if build_res_base.returncode != 0 or build_res_head.returncode != 0:
        report["status"] = "build_failed"
        report["verdict"] = "build_failed"
        return report

    ctest_regressed = False
    ctest_improved = False
    if run_ctest:
        ct_base = _run_ctest(build_base, ctest_regex=ctest_regex, jobs=jobs, timeout=ctest_timeout)
        ct_head = _run_ctest(build_head, ctest_regex=ctest_regex, jobs=jobs, timeout=ctest_timeout)
        base_failed = set(ct_base.failed_tests)
        head_failed = set(ct_head.failed_tests)
        newly_failed = sorted(head_failed - base_failed)
        newly_fixed = sorted(base_failed - head_failed)
        ctest_regressed = bool(newly_failed) or (ct_base.returncode == 0 and ct_head.returncode != 0)
        ctest_improved = bool(newly_fixed) and not ctest_regressed
        report["ctest"] = {
            "base": ct_base.to_dict(),
            "head": ct_head.to_dict(),
            "newly_failed": newly_failed,
            "newly_fixed": newly_fixed,
            "regressed": ctest_regressed,
            "improved": ctest_improved,
        }

    ab_regressed = False
    ab_improved = False
    effective_asm = asm
    effective_box32 = box32
    if box32_preset:
        effective_asm = BOX32_AB_PRESETS[box32_preset]
        effective_box32 = True
    if effective_asm or hex_bytes:
        rc_ab, ab_payload = run_ab_pipeline(
            arch=build_res_head.arch,
            box64_bin=build_res_base.box64_bin,
            box64_b=build_res_head.box64_bin,
            asm=effective_asm,
            hex_bytes=hex_bytes,
            box32=effective_box32,
            rv64_profile=rv64_profile,
            rv64_profiles=rv64_profiles,
            nativeflags=nativeflags,
            compare_native=True,
            ignore_mxcsr_flags=True,
            jobs=jobs,
            tools_root=tools_root,
            timeout=timeout,
        )
        report["ab"] = ab_payload
        entries = ab_payload.get("entries")
        if isinstance(entries, list):
            verdicts = {e.get("ab_verdict") for e in entries if isinstance(e, dict)}
            if "regressed" in verdicts or rc_ab != 0:
                ab_regressed = True
            elif "improved" in verdicts:
                ab_improved = True
        elif rc_ab != 0:
            ab_regressed = True

    bench_regressed = False
    if bench_kernels:
        bench_rep = run_micro_bench(
            arch=build_res_head.arch,
            box64_bin=build_res_base.box64_bin,
            box64_b=build_res_head.box64_bin,
            kernels_spec=bench_kernels,
            include_box32=box32,
            rv64_profile=rv64_profile,
            rv64_profiles=rv64_profiles,
            nativeflags=nativeflags,
            jobs=jobs,
            tools_root=tools_root,
            timeout=timeout,
        )
        report["bench"] = bench_rep
        if bench_rep.get("status") != "pass":
            bench_regressed = True

    if ctest_regressed or ab_regressed or bench_regressed:
        verdict = "regressed"
        status = "fail"
    elif ctest_improved or ab_improved:
        verdict = "improved"
        status = "pass"
    else:
        verdict = "pass"
        status = "pass"

    report["verdict"] = verdict
    report["status"] = status
    return report


def render_pr_test_markdown(report: dict[str, object]) -> str:
    """Render a concise maintainer-ready Markdown summary for PR regression results."""
    pr_num = report.get("pr_number")
    title = f"PR #{pr_num}" if pr_num is not None else "Ref Comparison"
    base_sha = str(report.get("base_sha", ""))[:10]
    head_sha = str(report.get("head_sha", ""))[:10]
    lines = [
        f"# Box64 PR Regression Test — {title} (`{report.get('arch')}`)",
        "",
        f"- **Verdict**: `{report.get('verdict')}` (status: `{report.get('status')}`)",
        f"- **Commits**: base `{base_sha}` -> head `{head_sha}` (`box32={report.get('box32')}`)",
    ]

    bb = report.get("base_build") or {}
    hb = report.get("head_build") or {}
    if isinstance(bb, dict) and isinstance(hb, dict):
        lines.append(
            f"- **Builds**: base rc={bb.get('returncode')} ({bb.get('build_seconds')}s) | "
            f"head rc={hb.get('returncode')} ({hb.get('build_seconds')}s)"
        )

    ct = report.get("ctest")
    if isinstance(ct, dict):
        cb = ct.get("base") or {}
        ch = ct.get("head") or {}
        assert isinstance(cb, dict) and isinstance(ch, dict)
        lines.append(
            f"- **CTest**: base `{cb.get('passed')}/{cb.get('total')}` passed | "
            f"head `{ch.get('passed')}/{ch.get('total')}` passed"
        )
        if ct.get("newly_failed"):
            lines.append(f"  - **Newly failing**: {', '.join(f'`{t}`' for t in ct['newly_failed'])}")
        if ct.get("newly_fixed"):
            lines.append(f"  - **Newly fixed**: {', '.join(f'`{t}`' for t in ct['newly_fixed'])}")

    bench = report.get("bench")
    if isinstance(bench, dict):
        summary = bench.get("summary") or {}
        if isinstance(summary, dict) and isinstance(summary.get("delta_totals"), dict):
            dt = summary["delta_totals"]
            lines.append(
                f"- **Micro-Bench**: `{bench.get('status')}` "
                f"(Δ insts={dt.get('host_inst_count')}, Δ vsetvli={dt.get('vsetvli_count')}, "
                f"Δ bytes={dt.get('snippet_native_bytes')})"
            )

    lines.append("")
    return "\n".join(lines)
