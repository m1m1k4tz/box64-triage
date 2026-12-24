# SPDX-License-Identifier: MIT
"""Command-line interface for box64-triage."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

from .builder import configure_and_build_agent, generate_warm_wine_script
from .report import render_rca_markdown, write_rca_bundle
from .router import run_triage_pipeline, run_wrapper_pipeline


def _cmd_build(args: argparse.Namespace) -> int:
    if not args.box64_repo:
        print("error: --box64-repo (or $BOX64_REPO) is required", file=sys.stderr)
        return 2
    res = configure_and_build_agent(
        args.box64_repo,
        args.build_dir,
        arch=args.arch,
        c_flags=args.c_flags,
        jobs=args.jobs,
        reconfigure=args.reconfigure,
        extra_cmake_args=args.cmake_arg,
    )
    if args.format == "json":
        sys.stdout.write(json.dumps(res.to_dict(), indent=2) + "\n")
    else:
        sys.stdout.write(
            f"Build dir: {res.build_dir} (arch={res.arch}, "
            f"ninja={res.used_ninja}, mold={res.used_mold}, ccache={res.used_ccache})\n"
            f"Configure: {res.configure_seconds:.2f}s | Build: {res.build_seconds:.2f}s | "
            f"Exit: {res.returncode}\n"
            f"Binary:    {res.box64_bin}\n"
        )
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
        default="/tmp/box64-build-agent",
        help="Out-of-tree build directory (default: /tmp/box64-build-agent).",
    )
    p_build.add_argument("--arch", choices=("x86_64", "arm64", "rv64", "la64", "ppc64le"), default=None)
    p_build.add_argument("--c-flags", default="-O1 -g1", help="CMAKE_C_FLAGS (default: '-O1 -g1').")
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
    p_run.add_argument("--support-header", default=None, help="Optional C header for Route A wrapperhelper solving.")
    p_run.add_argument("--env", action="append", default=[], help="Extra KEY=VAL env override (repeatable).")
    p_run.add_argument("--timeout", type=float, default=60.0, help="Per-run timeout in seconds.")
    p_run.add_argument("--run-oracle", action="store_true", help="Invoke box64-dynarec-oracle on Route B crashes.")
    p_run.add_argument("--auto-apply", action="store_true", help="Auto-apply trivial Route A primitives & retest.")
    p_run.add_argument("--skip-bisect", action="store_true", help="Skip Step 2 flag-matrix bisection.")
    p_run.add_argument("--format", choices=("markdown", "json"), default="markdown")
    p_run.add_argument("cmd", nargs=argparse.REMAINDER, help="Failing guest command after '--'.")
    p_run.set_defaults(func=_cmd_run)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
