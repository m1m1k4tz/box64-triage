# SPDX-License-Identifier: MIT
"""Command-line interface for box64-triage."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

from .bench import (
    MICRO_KERNELS,
    compare_bench_reports,
    render_bench_markdown,
    run_macro_bench,
    run_micro_bench,
)
from .box32_suite import BOX32_PROBES, run_box32_regression_suite
from .builder import configure_and_build_agent, default_build_dir, generate_warm_wine_script
from .gpu_suite import GPU_PROBES, format_gpu_report, run_gpu_suite
from .pr_test import DEFAULT_UPSTREAM_URL, render_pr_test_markdown, run_pr_regression_test
from .qemu import probe_all_rv64_profiles
from .report import render_rca_markdown, write_rca_bundle
from .router import BOX32_AB_PRESETS, run_ab_pipeline, run_triage_pipeline, run_wrapper_pipeline
from .strongmem_suite import format_strongmem_report, run_strongmem_suite


def _cmd_build(args: argparse.Namespace) -> int:
    if not args.box64_repo:
        print("error: --box64-repo (or $BOX64_REPO) is required", file=sys.stderr)
        return 2
    eff_build_dir = args.build_dir or default_build_dir(box32=args.box32, arch=args.arch)
    res = configure_and_build_agent(
        args.box64_repo,
        eff_build_dir,
        arch=args.arch,
        c_compiler=args.cc,
        c_flags=args.c_flags,
        jobs=args.jobs,
        reconfigure=args.reconfigure,
        box32=args.box32,
        box32_binfmt=args.box32_binfmt,
        nogit=not args.with_git,
        fast=args.fast,
        extra_cmake_args=args.cmake_arg,
    )
    if args.format == "json":
        sys.stdout.write(json.dumps(res.to_dict(), indent=2) + "\n")
    else:
        cc_info = f", cc={res.c_compiler}" if res.c_compiler else ""
        b32_info = ", box32=ON" if res.box32 else ""
        sys.stdout.write(
            f"Build dir: {res.build_dir} (arch={res.arch}{cc_info}{b32_info}, "
            f"ninja={res.used_ninja}, mold={res.used_mold}, ccache={res.used_ccache})\n"
            f"Configure: {res.configure_seconds:.2f}s | Build: {res.build_seconds:.2f}s | "
            f"Exit: {res.returncode}\n"
            f"Binary:    {res.box64_bin}\n"
        )
        for warn in res.warnings:
            sys.stderr.write(f"warning: {warn}\n")
        if res.returncode != 0 and res.stderr_tail:
            sys.stderr.write(res.stderr_tail + "\n")
    return res.returncode


def _cmd_wine_env(args: argparse.Namespace) -> int:
    script = generate_warm_wine_script(
        args.prefix,
        args.work,
        mode=args.mode,
        persist_seconds=args.persist,
    )
    if args.output:
        out = Path(args.output)
        out.write_text(script, encoding="utf-8")
        out.chmod(0o755)
    else:
        sys.stdout.write(script)
    return 0


def _cmd_wrapper_flow(args: argparse.Namespace) -> int:
    if not args.box64_repo:
        print("error: --box64-repo (or $BOX64_REPO) is required", file=sys.stderr)
        return 2
    res = run_wrapper_pipeline(
        args.log,
        args.box64_repo,
        args.out_dir,
        tools_root=args.tools_root,
        support_header=args.support_header,
        bits=args.bits,
        target_arch=args.arch,
        so_search_dirs=args.so_search_dir,
        auto_apply=args.auto_apply,
        build_dir=args.build_dir,
    )
    sys.stdout.write(json.dumps(res.to_dict(), indent=2) + "\n")
    return 0


def _parse_kv_env(items: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in items:
        if "=" not in item:
            raise ValueError(f"Invalid --env entry (expected KEY=VAL): {item}")
        k, v = item.split("=", 1)
        out[k] = v
    return out


def _cmd_run(args: argparse.Namespace) -> int:
    target_cmd = list(args.cmd)
    if target_cmd and target_cmd[0] == "--":
        target_cmd = target_cmd[1:]
    if not target_cmd:
        print("error: provide a target command after '--'", file=sys.stderr)
        return 2

    box64_bin = args.box64
    if not box64_bin:
        cand = Path(args.build_dir) / "box64"
        if cand.is_file():
            box64_bin = str(cand)
        else:
            box64_bin = "box64"

    extra_env = _parse_kv_env(args.env)
    bundle = run_triage_pipeline(
        box64_bin,
        target_cmd,
        args.out_dir,
        box64_repo=args.box64_repo,
        tools_root=args.tools_root,
        target_arch=args.arch,
        support_header=args.support_header,
        extra_env=extra_env,
        timeout=args.timeout,
        run_oracle=args.run_oracle,
        auto_apply=args.auto_apply,
        build_dir=args.build_dir,
        skip_bisect=args.skip_bisect,
        qemu_bin=args.qemu,
        qemu_cpu=args.qemu_cpu,
        rv64_profile=args.rv64_profile,
        sysroot=args.sysroot,
        no_qemu=args.no_qemu,
        nativeflags=args.nativeflags,
    )
    md_path, json_path = write_rca_bundle(bundle, args.out_dir)

    if args.format == "json":
        payload = bundle.to_dict()
        payload["report_md"] = str(md_path)
        payload["report_json"] = str(json_path)
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    else:
        sys.stdout.write(render_rca_markdown(bundle))
        sys.stdout.write(f"\nSaved RCA bundle: {md_path} and {json_path}\n")

    return 0 if bundle.route == "passed" else 1


def _cmd_rv64_profiles(args: argparse.Namespace) -> int:
    data = probe_all_rv64_profiles(qemu_bin=args.qemu)
    if args.format == "json":
        sys.stdout.write(json.dumps(data, indent=2) + "\n")
    else:
        qbin = data.get("qemu_bin") or "none"
        qver = data.get("qemu_version")
        if qver:
            sys.stdout.write(f"QEMU: {qbin} ({qver})\n")
        profiles = data.get("profiles") or []
        for row in profiles:
            assert isinstance(row, dict)
            status = "OK" if row["supported"] else f"UNSUPPORTED ({row['error']})"
            sys.stdout.write(f"{row['name']:14s} [{status}] {row['cpu_spec']}\n")
    return 0


def _cmd_box32_test(args: argparse.Namespace) -> int:
    box64_bin = args.box64
    if not box64_bin:
        cand = Path(args.build_dir) / "box64"
        box64_bin = str(cand) if cand.is_file() else "box64"
    cases = [c.strip() for c in args.cases.split(",") if c.strip()] if args.cases else None
    rc, payload = run_box32_regression_suite(
        box64_bin,
        box64_b=args.box64_b,
        cases=cases,
        box64_repo=args.box64_repo,
        target_arch=args.arch,
        qemu_bin=args.qemu,
        qemu_cpu=args.qemu_cpu,
        rv64_profile=args.rv64_profile,
        sysroot=args.sysroot,
        no_qemu=args.no_qemu,
        timeout=args.timeout,
    )
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    if args.format == "json":
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    else:
        sys.stdout.write(
            f"Box32 regression suite ({payload['arch']}): "
            f"{payload['passed']}/{payload['total']} passed (status={payload['status']})\n"
        )
        for c in payload.get("cases", []):
            verdict = f" [A/B: {c['ab_verdict']}]" if "ab_verdict" in c else ""
            sys.stdout.write(
                f"  [{c['status'].upper():13s}] {c['name']}{verdict} (rc={c['returncode']}, {c['duration_seconds']}s)\n"
            )
            if c["status"] != "pass" and c.get("stderr"):
                sys.stdout.write(f"                  {c['stderr'].splitlines()[0][:140]}\n")
            if "b" in c and c["b"]["status"] != "pass" and c["b"].get("stderr"):
                sys.stdout.write(f"                  [B] {c['b']['stderr'].splitlines()[0][:140]}\n")
    return rc


def _cmd_ab(args: argparse.Namespace) -> int:
    box64_bin = args.box64
    if not box64_bin:
        cand = Path(args.build_dir) / "box64"
        box64_bin = str(cand) if cand.is_file() else "box64"

    asm_snippet = args.asm
    is_box32 = bool(args.box32 or args.box32_preset)
    if args.box32_preset:
        asm_snippet = BOX32_AB_PRESETS[args.box32_preset][0]

    rc, payload = run_ab_pipeline(
        arch=args.arch,
        box64_bin=box64_bin,
        box64_b=args.box64_b,
        asm=asm_snippet,
        hex_bytes=args.hex_bytes,
        box32=is_box32,
        rv64_profile=args.rv64_profile,
        rv64_profiles=args.rv64_profiles,
        qemu_cpu=args.qemu_cpu,
        nativeflags=args.nativeflags,
        no_dynarec_test=args.no_dynarec_test,
        no_check_flags=args.no_check_flags,
        cosim_3527=args.cosim_3527,
        seed=args.seed,
        seeds=args.seeds,
        fp_edges=args.fp_edges,
        fp_precision=args.fp_precision,
        rounding_modes=args.rounding_modes,
        compare_native=args.compare_native,
        ignore_mxcsr_flags=args.ignore_mxcsr_flags,
        scratch_reg=args.scratch_reg,
        extra_env=_parse_kv_env(args.env) if args.env else None,
        jobs=args.jobs,
        tools_root=args.tools_root,
        timeout=args.timeout,
    )
    if args.compact:
        sys.stdout.write(json.dumps(payload, separators=(",", ":")) + "\n")
    else:
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    return rc


def _cmd_bench(args: argparse.Namespace) -> int:
    if args.list_kernels:
        kernels_out = [k.to_dict() for k in MICRO_KERNELS.values()]
        if args.format == "json":
            sys.stdout.write(json.dumps({"mode": "list_kernels", "kernels": kernels_out}, indent=2) + "\n")
        else:
            for k in MICRO_KERNELS.values():
                tag = "default" if k.default else "opt-in"
                m32_tag = " [box32]" if k.m32 else ""
                sys.stdout.write(f"{k.name:20s} [{k.category:8s}] ({tag}{m32_tag}) {k.description}\n")
        return 0

    if args.compare_json:
        base_path, cand_path = Path(args.compare_json[0]), Path(args.compare_json[1])
        base_rep = json.loads(base_path.read_text(encoding="utf-8"))
        cand_rep = json.loads(cand_path.read_text(encoding="utf-8"))
        report = compare_bench_reports(
            base_rep,
            cand_rep,
            base_label=base_path.name,
            cand_label=cand_path.name,
        )
        if args.out:
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        if args.format == "json":
            if args.compact:
                sys.stdout.write(json.dumps(report, separators=(",", ":")) + "\n")
            else:
                sys.stdout.write(json.dumps(report, indent=2) + "\n")
        else:
            sys.stdout.write(render_bench_markdown(report))
        return 0 if report.get("status") == "pass" else 1

    target_cmd = list(args.cmd)
    if target_cmd and target_cmd[0] == "--":
        target_cmd = target_cmd[1:]

    box64_bin = args.box64
    if not box64_bin:
        cand = Path(args.build_dir) / "box64"
        box64_bin = str(cand) if cand.is_file() else "box64"

    extra_env = _parse_kv_env(args.env) if args.env else None
    if target_cmd:
        report = run_macro_bench(
            box64_bin,
            target_cmd,
            box64_b=args.box64_b,
            arch=args.arch,
            box64_repo=args.box64_repo,
            qemu_bin=args.qemu,
            qemu_cpu=args.qemu_cpu,
            rv64_profile=args.rv64_profile,
            sysroot=args.sysroot,
            no_qemu=args.no_qemu,
            qemu_plugin=args.qemu_plugin,
            use_perf=args.perf,
            runs=args.runs,
            warmup=args.warmup,
            profile_pass=not args.no_profile_pass,
            extra_env=extra_env or {},
            timeout=args.timeout,
        )
    else:
        nativeflags = args.nativeflags
        no_dynarec_test = args.no_dynarec_test
        no_check_flags = args.no_check_flags
        if args.production:
            no_dynarec_test = True
            no_check_flags = True
            if nativeflags is None:
                nativeflags = 1
        report = run_micro_bench(
            arch=args.arch,
            box64_bin=box64_bin,
            box64_b=args.box64_b,
            kernels_spec=args.kernels or "default",
            include_box32=args.box32,
            rv64_profile=args.rv64_profile,
            rv64_profiles=args.rv64_profiles,
            qemu_cpu=args.qemu_cpu,
            nativeflags=nativeflags,
            no_dynarec_test=no_dynarec_test,
            no_check_flags=no_check_flags,
            compare_native=not args.no_compare_native,
            ignore_mxcsr_flags=not args.strict_mxcsr_flags,
            extra_env=extra_env,
            jobs=args.jobs,
            tools_root=args.tools_root,
            timeout=args.timeout,
        )

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if args.format == "json":
        if args.compact:
            sys.stdout.write(json.dumps(report, separators=(",", ":")) + "\n")
        else:
            sys.stdout.write(json.dumps(report, indent=2) + "\n")
    else:
        sys.stdout.write(render_bench_markdown(report))

    return 0 if report.get("status") == "pass" else 1


def _cmd_pr_test(args: argparse.Namespace) -> int:
    if not args.box64_repo:
        print("error: --box64-repo (or $BOX64_REPO) is required", file=sys.stderr)
        return 2
    if args.pr is None and not args.head_ref:
        print("error: provide either --pr <NUMBER> or --head-ref <REF>", file=sys.stderr)
        return 2

    report = run_pr_regression_test(
        args.box64_repo,
        pr_number=args.pr,
        remote_url=args.remote_url,
        base_ref=args.base_ref,
        head_ref=args.head_ref,
        work_dir=args.work_dir,
        arch=args.arch,
        box32=args.box32,
        c_compiler=args.cc,
        c_flags=args.c_flags,
        jobs=args.jobs,
        cmake_args=args.cmake_arg,
        run_ctest=not args.skip_ctest,
        ctest_regex=args.ctest_regex,
        ctest_timeout=args.ctest_timeout,
        asm=args.asm,
        hex_bytes=args.hex_bytes,
        box32_preset=args.box32_preset,
        bench_kernels=args.bench_kernels,
        rv64_profile=args.rv64_profile,
        rv64_profiles=args.rv64_profiles,
        nativeflags=args.nativeflags,
        tools_root=args.tools_root,
        timeout=args.timeout,
    )

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if args.format == "json":
        if args.compact:
            sys.stdout.write(json.dumps(report, separators=(",", ":")) + "\n")
        else:
            sys.stdout.write(json.dumps(report, indent=2) + "\n")
    else:
        sys.stdout.write(render_pr_test_markdown(report))

    return 0 if report.get("status") == "pass" else 1


def _cmd_gpu_test(args: argparse.Namespace) -> int:
    box64_bin = args.box64 or str(Path(args.build_dir) / "box64")
    cases = [c.strip() for c in args.cases.split(",") if c.strip()] if args.cases else None
    report = run_gpu_suite(
        box64_bin,
        arch=args.arch,
        cases=cases,
        qemu_bin=args.qemu,
        qemu_cpu=args.qemu_cpu,
        rv64_profile=args.rv64_profile,
        sysroot=args.sysroot,
        no_qemu=args.no_qemu,
        timeout=args.timeout,
    )
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8")

    if args.format == "json":
        sys.stdout.write(json.dumps(report.to_dict(), indent=2) + "\n")
    else:
        sys.stdout.write(format_gpu_report(report) + "\n")
    return 0 if report.passed else 1


def _cmd_strongmem_test(args: argparse.Namespace) -> int:
    box64_bin = args.box64 or str(Path(args.build_dir) / "box64")
    report = run_strongmem_suite(
        box64_bin,
        arch=args.arch,
        qemu_bin=args.qemu,
        qemu_cpu=args.qemu_cpu,
        rv64_profile=args.rv64_profile,
        sysroot=args.sysroot,
        no_qemu=args.no_qemu,
        smoke_iters=args.smoke_iters,
        timeout=args.timeout,
    )
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8")

    if args.format == "json":
        sys.stdout.write(json.dumps(report.to_dict(), indent=2) + "\n")
    else:
        sys.stdout.write(format_strongmem_report(report) + "\n")
    return 0 if report.passed else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="box64-triage",
        description=(
            "Unified Box64 RCA triage router, fast incremental agent build helper "
            "(Ninja + mold + ccache at -O1 -g1), and wrapperhelper automation."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # build (Phase 1)
    p_build = sub.add_parser(
        "build",
        help="Configure & build Box64 with fast incremental Ninja + mold + ccache (-O1 -g1).",
    )
    p_build.add_argument(
        "--box64-repo",
        default=os.environ.get("BOX64_REPO"),
        help="Path to Box64 repository checkout (default: $BOX64_REPO).",
    )
    p_build.add_argument(
        "--build-dir",
        default=None,
        help="Out-of-tree build directory (default: /tmp/box64-build-agent or /tmp/box64-build-agent_box32 with --box32).",
    )
    p_build.add_argument("--arch", choices=("x86_64", "arm64", "rv64", "la64", "ppc64le"), default=None)
    p_build.add_argument(
        "--box32",
        action="store_true",
        help="Enable Box32 (-DBOX32=ON) and default to a separate *_box32 build directory.",
    )
    p_build.add_argument(
        "--box32-binfmt",
        action="store_true",
        help="Also enable -DBOX32_BINFMT=ON on native builds (ignored when cross-compiling).",
    )
    p_build.add_argument(
        "--cc",
        default=None,
        help="Explicit C compiler (auto-detects cross-compiler such as riscv64-linux-gnu-gcc-14 when cross-building).",
    )
    p_build.add_argument("--c-flags", default="-O1 -g1", help="CMAKE_C_FLAGS (default: '-O1 -g1').")
    p_build.add_argument(
        "--fast",
        action="store_true",
        help="Skip DWARF debug info (-O1 -g0 when --c-flags is default) for faster RV64/ARM64 cross-builds.",
    )
    p_build.add_argument(
        "--with-git",
        action="store_true",
        help="Include git_head.h tracking (default passes -DNOGIT=1 to improve ccache hit rate across worktrees).",
    )
    p_build.add_argument("-j", "--jobs", type=int, default=None, help="Parallel ninja jobs.")
    p_build.add_argument("--reconfigure", action="store_true", help="Force re-running CMake configure.")
    p_build.add_argument(
        "--cmake-arg",
        action="append",
        default=[],
        help="Additional raw CMake argument (repeatable).",
    )
    p_build.add_argument("--format", choices=("text", "json"), default="text")
    p_build.set_defaults(func=_cmd_build)

    # wine-env (Phase 1)
    p_wine = sub.add_parser(
        "wine-env",
        help="Emit a CoW (overlayfs/reflink) Wine prefix + warm wineserver launcher script.",
    )
    p_wine.add_argument("--prefix", required=True, help="Clean base Wine prefix directory.")
    p_wine.add_argument("--work", required=True, help="Working directory for CoW overlay/clone.")
    p_wine.add_argument("--mode", choices=("auto", "overlayfs", "reflink"), default="auto")
    p_wine.add_argument("--persist", type=int, default=300, help="wineserver persistence seconds.")
    p_wine.add_argument("-o", "--output", default=None, help="Write executable script to file.")
    p_wine.set_defaults(func=_cmd_wine_env)

    # wrapper-flow (Phase 3)
    p_wrap = sub.add_parser(
        "wrapper-flow",
        help="Run Phase 3 wrapper triage (box64-wrapper-diff + wrapperhelper) directly on a crash log.",
    )
    p_wrap.add_argument("--log", required=True, help="Path to captured Box64 stderr log.")
    p_wrap.add_argument(
        "--box64-repo",
        default=os.environ.get("BOX64_REPO"),
        help="Path to Box64 checkout (default: $BOX64_REPO).",
    )
    p_wrap.add_argument("--out-dir", default="/tmp/box64-triage-wrapper", help="Working output dir.")
    p_wrap.add_argument("--tools-root", default=None, help="Directory containing sibling box64-* repos.")
    p_wrap.add_argument("--support-header", default=None, help="Optional C support header for wrapperhelper.")
    p_wrap.add_argument("--bits", type=int, choices=(32, 64), default=None)
    p_wrap.add_argument("--arch", choices=("arm64", "rv64", "la64", "ppc64le", "x86_64"), default=None)
    p_wrap.add_argument("--so-search-dir", action="append", default=[])
    p_wrap.add_argument("--auto-apply", action="store_true", help="Auto-apply trivial GO/GOW/DATA primitives.")
    p_wrap.add_argument("--build-dir", default="/tmp/box64-build-agent")
    p_wrap.set_defaults(func=_cmd_wrapper_flow)

    # run (Phase 2 + 3 unified pipeline)
    p_run = sub.add_parser(
        "run",
        help="Run baseline capture -> flag bisection -> tool dispatch -> compact rca_report.md/json.",
    )
    p_run.add_argument("--box64", default=None, help="Path to box64 binary (default: <build-dir>/box64 or box64).")
    p_run.add_argument(
        "--box64-repo",
        default=os.environ.get("BOX64_REPO"),
        help="Path to Box64 checkout (default: $BOX64_REPO).",
    )
    p_run.add_argument("--build-dir", default="/tmp/box64-build-agent", help="Agent build dir.")
    p_run.add_argument("--out-dir", default="/tmp/box64-triage-out", help="Directory for logs and RCA bundle.")
    p_run.add_argument("--tools-root", default=None, help="Directory containing sibling box64-* repos.")
    p_run.add_argument("--arch", default="arm64", choices=("arm64", "rv64", "la64", "ppc64le", "x86_64"))
    p_run.add_argument("--qemu", default=None, help="Explicit QEMU user-mode binary for cross-arch Box64.")
    p_run.add_argument("--qemu-cpu", default=None, help="Optional QEMU -cpu forwarded to QEMU and box64-dynarec-oracle.")
    p_run.add_argument("--rv64-profile", default=None, help="Named RV64 QEMU profile forwarded to QEMU and oracle.")
    p_run.add_argument("--sysroot", default=None, help="Target sysroot passed to QEMU -L (auto-detected if omitted).")
    p_run.add_argument("--no-qemu", action="store_true", help="Disable automatic QEMU wrapping for cross-arch Box64.")
    p_run.add_argument("--nativeflags", type=int, choices=(0, 1), default=None, help="BOX64_DYNAREC_NATIVEFLAGS forwarded to oracle.")
    p_run.add_argument("--support-header", default=None, help="Optional C header for Route A wrapperhelper solving.")
    p_run.add_argument("--env", action="append", default=[], help="Extra KEY=VAL env override (repeatable).")
    p_run.add_argument("--timeout", type=float, default=60.0, help="Per-run timeout in seconds.")
    p_run.add_argument("--run-oracle", action="store_true", help="Invoke box64-dynarec-oracle on Route B crashes.")
    p_run.add_argument("--auto-apply", action="store_true", help="Auto-apply trivial Route A primitives & retest.")
    p_run.add_argument("--skip-bisect", action="store_true", help="Skip Step 2 flag-matrix bisection.")
    p_run.add_argument("--format", choices=("markdown", "json"), default="markdown")
    p_run.add_argument("cmd", nargs=argparse.REMAINDER, help="Failing guest command after '--'.")
    p_run.set_defaults(func=_cmd_run)

    # rv64-profiles
    p_prof = sub.add_parser(
        "rv64-profiles",
        help="List and probe RV64 QEMU CPU profiles (VLEN=128/256, Zba/Zbb/Zbs, Zfa, Zacas).",
    )
    p_prof.add_argument("--qemu", default=None, help="Explicit qemu-riscv64 binary path.")
    p_prof.add_argument("--format", choices=("text", "json"), default="text")
    p_prof.set_defaults(func=_cmd_rv64_profiles)

    # ab (RV64/ARM64 A/B harness + #3527 SPILL_NF_REGISTERS cosim)
    p_ab = sub.add_parser(
        "ab",
        help="Run RV64/ARM64 A/B comparison, QEMU extension profile matrix (VLEN=128/256, Zfa, Zacas), and #3527 cosim probe.",
    )
    src = p_ab.add_mutually_exclusive_group(required=True)
    src.add_argument("--asm", help="x86_64 / i386 assembly snippet (Intel syntax).")
    src.add_argument("--hex", dest="hex_bytes", help="Raw x86 machine-code hex bytes.")
    src.add_argument(
        "--box32-preset",
        choices=sorted(BOX32_AB_PRESETS.keys()),
        default=None,
        help="Built-in 32-bit Box32 regression preset (x87_fpu, tls_gs, flags32); implies --box32.",
    )
    p_ab.add_argument(
        "--box32",
        "--m32",
        dest="box32",
        action="store_true",
        help="Assemble and run as 32-bit i386 (ELFCLASS32 / --m32) for Box32 cosimulation.",
    )
    p_ab.add_argument("--arch", default="rv64", choices=("rv64", "arm64", "la64", "ppc64le", "x86_64"))
    p_ab.add_argument("--box64", default=None, help="Primary Box64 binary (A).")
    p_ab.add_argument("--box64-b", default=None, help="Optional candidate Box64 binary (B) for A/B diff.")
    p_ab.add_argument("--build-dir", default="/tmp/box64-build-rv64", help="Fallback build dir for --box64.")
    p_ab.add_argument("--tools-root", default=None, help="Directory containing sibling box64-* repos.")
    p_ab.add_argument("--qemu-cpu", default=None, help="Explicit QEMU -cpu string.")
    p_ab.add_argument("--rv64-profile", default=None, help="Single named RV64 CPU profile (e.g. vlen256_zfa).")
    p_ab.add_argument("--rv64-profiles", default=None, help="Multi-profile sweep ('default', 'all', or comma-separated names).")
    p_ab.add_argument("--nativeflags", type=int, choices=(0, 1), default=None, help="BOX64_DYNAREC_NATIVEFLAGS (0-1).")
    p_ab.add_argument("--no-dynarec-test", action="store_true", help="Disable BOX64_DYNAREC_TEST (use with --compare-native).")
    p_ab.add_argument("--no-check-flags", action="store_true", help="Skip trailing pushfq; pop r15 flag check so final loop branches can fuse.")
    p_ab.add_argument("--cosim-3527", action="store_true", help="Run 3-way #3527 SPILL_NF_REGISTERS cosim matrix.")
    p_ab.add_argument("--seed", type=int, default=None)
    p_ab.add_argument("--seeds", default=None)
    p_ab.add_argument("--fp-edges", action="store_true")
    p_ab.add_argument("--fp-precision", choices=("f32", "f64", "both"), default="both")
    p_ab.add_argument("--rounding-modes", action="store_true")
    p_ab.add_argument("--compare-native", action="store_true")
    p_ab.add_argument("--ignore-mxcsr-flags", action="store_true")
    p_ab.add_argument("--scratch-reg", default=None)
    p_ab.add_argument("--env", action="append", default=[], help="Extra KEY=VAL env override passed to Box64 (repeatable).")
    p_ab.add_argument("-j", "--jobs", type=int, default=None, help="Parallel worker threads forwarded to box64-dynarec-oracle.")
    p_ab.add_argument("--timeout", type=float, default=120.0)
    p_ab.add_argument("--compact", action="store_true")
    p_ab.set_defaults(func=_cmd_ab)

    # bench (Standalone runtime & codegen profiler / A/B benchmark harness)
    p_bench = sub.add_parser(
        "bench",
        help=(
            "Run curated micro-kernel codegen/A-B benchmarks (default) or profile a real guest "
            "binary after '--' (BOX64_DYNAREC_MISSING, block stats, wall-clock median, optional QEMU/perf)."
        ),
    )
    p_bench.add_argument(
        "--list-kernels",
        action="store_true",
        help="List all built-in micro-kernels and exit.",
    )
    p_bench.add_argument(
        "--compare-json",
        nargs=2,
        metavar=("BASE_JSON", "CAND_JSON"),
        default=None,
        help="Compare two previously saved box64-triage bench JSON reports without re-running.",
    )
    p_bench.add_argument(
        "--kernels",
        default=None,
        help="Micro-kernel selection ('default', 'all', 'quickwins', 'batch2', or comma-separated kernel names).",
    )
    p_bench.add_argument(
        "--box32",
        action="store_true",
        help="Include Box32 32-bit micro-kernels when using --kernels default.",
    )
    p_bench.add_argument("--arch", default="rv64", choices=("rv64", "arm64", "la64", "ppc64le", "x86_64"))
    p_bench.add_argument("--box64", default=None, help="Primary Box64 binary (A).")
    p_bench.add_argument("--box64-b", default=None, help="Optional candidate Box64 binary (B) for A/B comparison.")
    p_bench.add_argument("--build-dir", default="/tmp/box64-build-rv64", help="Fallback build dir for --box64.")
    p_bench.add_argument(
        "--box64-repo",
        default=os.environ.get("BOX64_REPO"),
        help="Optional Box64 checkout (used to auto-locate x86lib/ for Box32 macro guests).",
    )
    p_bench.add_argument("--tools-root", default=None, help="Directory containing sibling box64-* repos.")
    p_bench.add_argument("--qemu", default=None, help="Explicit QEMU user-mode binary for cross-arch macro runs.")
    p_bench.add_argument("--qemu-cpu", default=None, help="Explicit QEMU -cpu string.")
    p_bench.add_argument("--rv64-profile", default=None, help="Single named RV64 CPU profile (e.g. vlen256_zfa).")
    p_bench.add_argument("--rv64-profiles", default=None, help="Multi-profile sweep for micro-kernels.")
    p_bench.add_argument("--sysroot", default=None, help="Target sysroot passed to QEMU -L.")
    p_bench.add_argument("--no-qemu", action="store_true", help="Disable automatic QEMU wrapping.")
    p_bench.add_argument("--qemu-plugin", default=None, help="Path to QEMU TCG instruction-counting plugin (libinsn.so).")
    p_bench.add_argument("--perf", action="store_true", help="Collect bare-metal `perf stat` counters on timed macro runs.")
    p_bench.add_argument("--runs", type=int, default=3, help="Number of timed macro runs per binary (default: 3).")
    p_bench.add_argument("--warmup", type=int, default=1, help="Number of untimed warmup macro runs (default: 1).")
    p_bench.add_argument("--no-profile-pass", action="store_true", help="Skip BOX64_DYNAREC_MISSING/LOG profiling pass on macro runs.")
    p_bench.add_argument("--nativeflags", type=int, choices=(0, 1), default=None, help="BOX64_DYNAREC_NATIVEFLAGS for micro-kernels.")
    p_bench.add_argument("--no-dynarec-test", action="store_true", help="Disable BOX64_DYNAREC_TEST on micro-kernels.")
    p_bench.add_argument("--no-check-flags", action="store_true", help="Skip trailing pushfq; pop r15 flag check on micro-kernels.")
    p_bench.add_argument(
        "--production",
        action="store_true",
        help="Benchmark true production codegen (--no-dynarec-test --no-check-flags --nativeflags 1; still checks correctness via --compare-native).",
    )
    p_bench.add_argument("--no-compare-native", action="store_true", help="Disable native x86_64 comparison on micro-kernels.")
    p_bench.add_argument("--strict-mxcsr-flags", action="store_true", help="Do not ignore sticky MXCSR exception bits on micro-kernels.")
    p_bench.add_argument("-j", "--jobs", type=int, default=None, help="Parallel worker threads across kernels and oracle sweeps.")
    p_bench.add_argument("--env", action="append", default=[], help="Extra KEY=VAL env override for micro or macro runs (repeatable).")
    p_bench.add_argument("--timeout", type=float, default=120.0, help="Per-invocation timeout in seconds (default: 120).")
    p_bench.add_argument("--format", choices=("markdown", "json"), default="markdown")
    p_bench.add_argument("--compact", action="store_true", help="Emit single-line JSON when --format json.")
    p_bench.add_argument("-o", "--out", default=None, help="Optional path to save the full structured JSON report.")
    p_bench.add_argument("cmd", nargs=argparse.REMAINDER, help="Optional macro guest command after '--'.")
    p_bench.set_defaults(func=_cmd_bench)

    # pr-test (Automated out-of-tree exact-base vs PR-head regression harness)
    p_pr = sub.add_parser(
        "pr-test",
        help="Automate out-of-tree exact-base vs PR-head clone, Ninja+ccache build, ctest, and optional A/B or micro-bench diff.",
    )
    p_pr.add_argument("--pr", type=int, default=None, help="Upstream GitHub PR number to fetch (pull/<N>/head).")
    p_pr.add_argument(
        "--remote-url",
        default=DEFAULT_UPSTREAM_URL,
        help=f"Git remote URL to fetch PR refs from (default: {DEFAULT_UPSTREAM_URL}).",
    )
    p_pr.add_argument("--base-ref", default=None, help="Explicit base git ref/SHA (default: merge-base or HEAD^1).")
    p_pr.add_argument("--head-ref", default=None, help="Explicit head git ref/SHA (alternative to --pr).")
    p_pr.add_argument(
        "--box64-repo",
        default=os.environ.get("BOX64_REPO"),
        help="Local Box64 git repo used as read-only shared clone source (default: $BOX64_REPO).",
    )
    p_pr.add_argument("--work-dir", default=None, help="Isolated out-of-tree workspace (default: /tmp/box64-pr-test-pr-<N>).")
    p_pr.add_argument("--arch", choices=("x86_64", "arm64", "rv64", "la64", "ppc64le"), default=None)
    p_pr.add_argument("--box32", action="store_true", help="Build both base and PR head with -DBOX32=ON.")
    p_pr.add_argument("--cc", default=None, help="Explicit C compiler.")
    p_pr.add_argument("--c-flags", default="-O1 -g1", help="CMAKE_C_FLAGS (default: '-O1 -g1').")
    p_pr.add_argument("-j", "--jobs", type=int, default=None, help="Parallel build/ctest/bench jobs.")
    p_pr.add_argument("--cmake-arg", action="append", default=[], help="Extra CMake argument (repeatable).")
    p_pr.add_argument("--skip-ctest", action="store_true", help="Skip running ctest on base and head builds.")
    p_pr.add_argument("--ctest-regex", default=None, help="Optional regex filter forwarded to ctest -R.")
    p_pr.add_argument("--ctest-timeout", type=float, default=300.0, help="CTest timeout per build in seconds.")
    p_pr.add_argument("--asm", default=None, help="Optional assembly snippet for oracle A/B diff between base and PR.")
    p_pr.add_argument("--hex", dest="hex_bytes", default=None, help="Optional raw hex bytes for oracle A/B diff.")
    p_pr.add_argument("--box32-preset", choices=sorted(BOX32_AB_PRESETS.keys()), default=None)
    p_pr.add_argument("--bench-kernels", default=None, help="Optional micro-bench kernel spec to A/B diff between base and PR.")
    p_pr.add_argument("--rv64-profile", default=None)
    p_pr.add_argument("--rv64-profiles", default=None)
    p_pr.add_argument("--nativeflags", type=int, choices=(0, 1), default=None)
    p_pr.add_argument("--tools-root", default=None)
    p_pr.add_argument("--timeout", type=float, default=120.0)
    p_pr.add_argument("--format", choices=("markdown", "json"), default="markdown")
    p_pr.add_argument("--compact", action="store_true")
    p_pr.add_argument("-o", "--out", default=None, help="Optional path to write full JSON report.")
    p_pr.set_defaults(func=_cmd_pr_test)

    # box32-test (reusable Box32 i386 runtime regression suite)
    p_b32 = sub.add_parser(
        "box32-test",
        help="Compile and run reusable Box32 (i386) runtime regression probes (mmap32, time64, float128/strtold), with optional A/B comparison.",
    )
    p_b32.add_argument("--box64", default=None, help="Primary Box64 binary (A).")
    p_b32.add_argument("--box64-b", default=None, help="Optional candidate Box64 binary (B) for A/B comparison.")
    p_b32.add_argument("--build-dir", default="/tmp/box64-build-agent_box32", help="Fallback build dir for --box64.")
    p_b32.add_argument(
        "--box64-repo",
        default=os.environ.get("BOX64_REPO"),
        help="Box64 repo path for auto x86lib BOX64_LD_LIBRARY_PATH (default: $BOX64_REPO).",
    )
    p_b32.add_argument("--arch", default="x86_64", choices=("x86_64", "rv64", "arm64", "la64", "ppc64le"))
    p_b32.add_argument(
        "--cases",
        default=None,
        help=f"Comma-separated probe names (default: all -> {','.join(BOX32_PROBES.keys())}).",
    )
    p_b32.add_argument("--qemu", default=None, help="Explicit QEMU user-mode binary.")
    p_b32.add_argument("--qemu-cpu", default=None, help="Explicit QEMU -cpu string.")
    p_b32.add_argument("--rv64-profile", default=None, help="Named RV64 QEMU profile.")
    p_b32.add_argument("--sysroot", default=None, help="Target sysroot for QEMU -L.")
    p_b32.add_argument("--no-qemu", action="store_true", help="Run Box64 natively without QEMU.")
    p_b32.add_argument("--timeout", type=float, default=30.0)
    p_b32.add_argument("--format", choices=("text", "json"), default="text")
    p_b32.add_argument("-o", "--out", default=None, help="Optional path to write full JSON report.")
    p_b32.set_defaults(func=_cmd_box32_test)

    # gpu-test (CUDA / NVML / ROCm mock-native runtime verification)
    p_gpu = sub.add_parser(
        "gpu-test",
        help="Compile and run mock-native CUDA/NVML/ROCm runtime E2E probes under Box64.",
    )
    p_gpu.add_argument("--box64", default=None, help="Path to box64 binary (default: <build-dir>/box64).")
    p_gpu.add_argument("--build-dir", default="/tmp/box64-build-agent", help="Fallback build dir for --box64.")
    p_gpu.add_argument("--arch", default="x86_64", choices=("x86_64", "rv64", "arm64", "la64", "ppc64le"))
    p_gpu.add_argument(
        "--cases",
        default=None,
        help=f"Comma-separated probe names (default: all -> {','.join(GPU_PROBES.keys())}).",
    )
    p_gpu.add_argument("--qemu", default=None, help="Explicit QEMU user-mode binary.")
    p_gpu.add_argument("--qemu-cpu", default=None, help="Explicit QEMU -cpu string.")
    p_gpu.add_argument("--rv64-profile", default=None, help="Named RV64 QEMU profile.")
    p_gpu.add_argument("--sysroot", default=None, help="Target sysroot for QEMU -L.")
    p_gpu.add_argument("--no-qemu", action="store_true", help="Run Box64 natively without QEMU.")
    p_gpu.add_argument("--timeout", type=float, default=30.0)
    p_gpu.add_argument("--format", choices=("text", "json"), default="text")
    p_gpu.add_argument("-o", "--out", default=None, help="Optional path to write full JSON report.")
    p_gpu.set_defaults(func=_cmd_gpu_test)

    # strongmem-test (STRONGMEM / x86-TSO #5027/#4606 barrier & litmus verification)
    p_sm = sub.add_parser(
        "strongmem-test",
        help="Verify STRONGMEM SMREAD/SMEND barrier emission (#5027/#4606) and run MP smoke test.",
    )
    p_sm.add_argument("--box64", default=None, help="Path to box64 binary (default: <build-dir>/box64).")
    p_sm.add_argument("--build-dir", default="/tmp/box64-build-agent", help="Fallback build dir for --box64.")
    p_sm.add_argument("--arch", default="rv64", choices=("arm64", "rv64", "la64", "ppc64le"))
    p_sm.add_argument("--qemu", default=None, help="Explicit QEMU user-mode binary.")
    p_sm.add_argument("--qemu-cpu", default=None, help="Explicit QEMU -cpu string (default on arm64: cortex-a53 + max).")
    p_sm.add_argument("--rv64-profile", default=None, help="Named RV64 QEMU profile.")
    p_sm.add_argument("--sysroot", default=None, help="Target sysroot for QEMU -L.")
    p_sm.add_argument("--no-qemu", action="store_true", help="Run Box64 natively without QEMU.")
    p_sm.add_argument("--smoke-iters", type=int, default=50000, help="Iterations for multi-threaded MP smoke test.")
    p_sm.add_argument("--timeout", type=float, default=30.0)
    p_sm.add_argument("--format", choices=("text", "json"), default="text")
    p_sm.add_argument("-o", "--out", default=None, help="Optional path to write full JSON report.")
    p_sm.set_defaults(func=_cmd_strongmem_test)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, OSError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
